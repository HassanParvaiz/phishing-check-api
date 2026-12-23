"""Automatische tests. Uitvoeren met:  python -m pytest"""

import pytest
from fastapi.testclient import TestClient

from app.main import app, limiter
from app.signalen import zoek_signalen

PHISHING = [
    "Beste klant, uw bankrekening is geblokkeerd. Bevestig binnen 24 uur uw gegevens via "
    "http://kbc-beveiliging.example.com",
    "Your account has been suspended. Verify your identity within 24 hours at "
    "http://paypal-secure.example.com or your account will be permanently closed.",
    "Votre compte bancaire a été suspendu. Confirmez vos informations dans les 24 heures sur "
    "http://bnpparibas-securite.example.com",
]
VEILIG = [
    "Dag Hassan, de les van morgen gaat door in lokaal B.204 in plaats van A.101. "
    "Vergeet je laptop niet mee te brengen. Groeten, Sofie",
    "Hi Sarah, thanks for sending the slides. Can we go through them tomorrow at 10?",
    "Bonjour Marie, la réunion de demain est déplacée à 14h. Merci.",
]


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def reset_teller():
    limiter.reset()


@pytest.mark.parametrize("tekst", PHISHING)
def test_phishing_is_verdacht(client, tekst):
    r = client.post("/check", json={"tekst": tekst})
    assert r.status_code == 200
    assert r.json()["label"] == "verdacht"
    assert r.json()["redenen"]


@pytest.mark.parametrize("tekst", VEILIG)
def test_gewone_mail_is_veilig(client, tekst):
    r = client.post("/check", json={"tekst": tekst})
    assert r.status_code == 200
    assert r.json()["label"] == "veilig"


@pytest.mark.parametrize("inhoud, melding", [
    ({"tekst": ""}, "leeg"),
    ({"tekst": "   \n "}, "leeg"),
    ({"tekst": "a" * 5001}, "maximaal"),
    ({"tekst": 123}, "moet tekst zijn"),
    ({}, "ontbreekt"),
    ({"tekst": "hallo", "extra": 1}, "onbekend veld"),
])
def test_ongeldige_invoer(client, inhoud, melding):
    r = client.post("/check", json=inhoud)
    assert r.status_code == 422
    assert melding in r.json()["details"][0]


def test_kapotte_json(client):
    r = client.post("/check", content="{kapot", headers={"content-type": "application/json"})
    assert r.status_code == 422


def test_te_groot_verzoek(client):
    assert client.post("/check", json={"tekst": "a" * 70_000}).status_code == 413


def test_lange_tekst_met_phishing_op_het_einde(client):
    tekst = "De vergadering van dinsdag verliep vlot en iedereen was aanwezig. " * 45 + PHISHING[0]
    assert client.post("/check", json={"tekst": tekst}).json()["label"] == "verdacht"


def test_rate_limit(client):
    codes = [client.post("/check", json={"tekst": "hallo"}).status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]


def test_ip_header_wordt_buiten_render_genegeerd(client, monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    codes = [
        client.post("/check", json={"tekst": "hallo"},
                    headers={"cf-connecting-ip": f"1.2.3.{i}"}).status_code
        for i in range(11)
    ]
    assert codes[-1] == 429


def test_documentatie_en_status(client):
    assert client.get("/docs").status_code == 200
    assert client.get("/health").json() == {"status": "ok"}


def test_waarschuwing_is_geen_signaal():
    assert zoek_signalen("We vragen nooit naar je pincode. Geef je wachtwoord nooit door.") == []


def test_echte_website_is_geen_signaal():
    assert zoek_signalen("Bekijk je pakket op https://www.bpost.be/track") == []
    codes = [s["code"] for s in zoek_signalen("Ga naar https://bpost-levering.example.com")]
    assert codes == ["nagemaakt_domein"]
