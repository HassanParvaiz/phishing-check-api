"""Phishing Check API: de webadressen (routes) en de basisbeveiliging."""

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded

from app.beoordeling import beoordeel
from app.model import PhishingModel
from app.schemas import MAX_LENGTE, CheckAntwoord, CheckVerzoek, Fout

LIMIET_PER_BEZOEKER = "10/minute"
LIMIET_TOTAAL = "60/minute"
MAX_BYTES = 64 * 1024  # ruim genoeg voor 5000 tekens


def bezoeker(request: Request) -> str:
    """Geeft het IP-adres van de bezoeker, om verzoeken per persoon te tellen."""
    # Op Render komt elk verzoek via Cloudflare binnen. Cloudflare vult deze header zelf in.
    # Buiten Render vertrouwen we hem niet, want dan kan iedereen er iets in zetten.
    if os.getenv("RENDER"):
        ip = request.headers.get("cf-connecting-ip")
        if ip:
            return ip
    return request.client.host if request.client else "onbekend"


limiter = Limiter(key_func=bezoeker)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Het model één keer laden bij het opstarten, niet bij elk verzoek.
    app.state.model = PhishingModel()
    yield


app = FastAPI(
    title="Phishing Check API",
    version="1.0.0",
    description=(
        "Stuur een tekst of e-mail en krijg terug of die verdacht is, met een score en redenen. "
        "Werkt het best voor Nederlands, Engels en Frans.\n\n"
        "**Let op:** dit is een studentenproject en een hulpmiddel, geen garantie. "
        "Stuur geen vertrouwelijke gegevens mee. Teksten worden niet opgeslagen."
    ),
    lifespan=lifespan,
)
app.state.limiter = limiter


@app.middleware("http")
async def weiger_te_grote_verzoeken(request: Request, call_next):
    lengte = request.headers.get("content-length", "0")
    if not lengte.isdigit() or int(lengte) > MAX_BYTES:
        return JSONResponse({"fout": "Het verzoek is te groot.", "details": []}, 413)
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def ongeldige_invoer(request: Request, exc: RequestValidationError):
    vertaling = {
        "missing": "Het veld 'tekst' ontbreekt.",
        "string_too_short": "De tekst mag niet leeg zijn.",
        "string_too_long": f"De tekst mag maximaal {MAX_LENGTE} tekens lang zijn.",
        "string_type": "Het veld 'tekst' moet tekst zijn.",
        "extra_forbidden": "Er staat een onbekend veld in het verzoek.",
        "json_invalid": "Het verzoek is geen geldige JSON.",
    }
    details = [vertaling.get(f["type"], "De invoer heeft een verkeerd formaat.") for f in exc.errors()]
    return JSONResponse({"fout": "Ongeldige invoer.", "details": details}, 422)


@app.exception_handler(RateLimitExceeded)
async def te_veel_verzoeken(request: Request, exc: RateLimitExceeded):
    return JSONResponse(
        {"fout": "Te veel verzoeken. Wacht een minuut en probeer opnieuw.",
         "details": [f"Limiet: {exc.detail}"]},
        429,
        headers={"Retry-After": "60"},
    )


@app.get("/", include_in_schema=False)
def start():
    return RedirectResponse("/docs")


@app.get("/health", summary="Controleer of de API werkt", tags=["status"])
def health():
    return {"status": "ok"}


@app.post(
    "/check",
    response_model=CheckAntwoord,
    summary="Controleer een tekst op phishing",
    tags=["phishing"],
    responses={
        413: {"model": Fout, "description": "Verzoek te groot"},
        422: {"model": Fout, "description": "Ongeldige invoer"},
        429: {"model": Fout, "description": "Te veel verzoeken"},
    },
)
@limiter.limit(LIMIET_PER_BEZOEKER)
@limiter.limit(LIMIET_TOTAAL, key_func=lambda: "iedereen")
def check(request: Request, verzoek: CheckVerzoek):
    kansen = request.app.state.model.voorspel(verzoek.tekst)
    return beoordeel(kansen, verzoek.tekst)
