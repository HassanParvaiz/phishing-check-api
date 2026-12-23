"""Combineert het AI-model en de signalen tot één oordeel."""

from app.signalen import zoek_signalen

# Deze waarden zijn gekozen op 600 testmails, zie "Hoe goed werkt het?" in de README.
DREMPEL_MODEL = 0.75   # vanaf hier beslist het model alleen
DREMPEL_TWIJFEL = 0.5  # tussen 0.5 en 0.75 zijn er ook signalen nodig
MIN_SIGNALEN = 2


def beoordeel(kansen: dict[str, float], tekst: str) -> dict:
    score = round(1 - kansen["legitiem"], 4)
    redenen = zoek_signalen(tekst)
    verdacht = score >= DREMPEL_MODEL or (
        score >= DREMPEL_TWIJFEL and len(redenen) >= MIN_SIGNALEN
    )

    if verdacht and not redenen:
        redenen = [{
            "code": "ai_patroon",
            "uitleg": "Het AI-model herkent een patroon van phishing of spam, "
                      "maar de regels vonden geen specifiek signaal.",
            "gevonden": None,
        }]
    if verdacht:
        advies = ("Klik niet op links en geef geen gegevens door. "
                  "Controleer het bericht via de officiële website of app van de afzender.")
    else:
        advies = ("Geen duidelijke phishing gevonden, maar geen enkele controle is perfect. "
                  "Controleer bij twijfel altijd de afzender.")
    return {
        "label": "verdacht" if verdacht else "veilig",
        "score": score,
        "redenen": redenen,
        "advies": advies,
        "model_kansen": kansen,
    }
