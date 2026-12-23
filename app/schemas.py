"""Beschrijft hoe een verzoek en een antwoord eruitzien. Pydantic controleert dat."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

MAX_LENGTE = 5000


class CheckVerzoek(BaseModel):
    model_config = ConfigDict(
        extra="forbid",  # onbekende velden worden geweigerd
        json_schema_extra={"examples": [{
            "tekst": "Beste klant, uw bankrekening is geblokkeerd. Bevestig binnen 24 uur "
                     "uw gegevens via http://kbc-beveiliging.example.com"
        }]},
    )
    # Eerst spaties weghalen, dan de lengte controleren: "   " telt dus als leeg.
    tekst: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_LENGTE)
    ] = Field(description=f"De tekst of e-mail om te controleren (1 tot {MAX_LENGTE} tekens).")


class Reden(BaseModel):
    code: str = Field(description="Korte naam van het signaal")
    uitleg: str = Field(description="Uitleg in gewone taal")
    gevonden: str | None = Field(description="Het stukje tekst waarin het signaal zit")


class ModelKansen(BaseModel):
    legitiem: float
    spam: float
    fraude: float


class CheckAntwoord(BaseModel):
    label: Literal["verdacht", "veilig"]
    score: float = Field(ge=0, le=1, description="0 = lijkt veilig, 1 = zeer verdacht")
    redenen: list[Reden]
    advies: str
    model_kansen: ModelKansen


class Fout(BaseModel):
    fout: str
    details: list[str] = []
