# Phishing Check API

Een publieke AI-API die controleert of een tekst of e-mail phishing is. Je stuurt een tekst en krijgt JSON terug met een **score**, een **label** (`verdacht` of `veilig`) en de **redenen**.

**Publieke URL:** https://phishing-check-api.onrender.com

**Documentatie en testen:** https://phishing-check-api.onrender.com/docs

> De API draait op een gratis server die na 15 minuten zonder verkeer in slaap valt. **De eerste call kan daardoor een minuut of langer duren.** Open eerst de documentatiepagina (`/docs`) en probeer daarna een verzoek.

## Welk probleem lost dit op?

Phishingberichten misleiden mensen in plaats van computers. Veel mensen voelen dat een bericht "raar" is, maar weten niet waarom. Deze API geeft een oordeel én legt in gewone taal uit welke trucs in het bericht zitten, zoals tijdsdruk of een nagemaakte website. Het werkt het best voor Nederlands, Engels en Frans.

## Gebruik

| Methode | Adres | Wat doet het? |
|---|---|---|
| `POST` | `/check` | Controleert een tekst |
| `GET` | `/health` | Toont of de API werkt |
| `GET` | `/docs` | Interactieve documentatie, je kan er meteen testen |

### Voorbeeldverzoek

```bash
curl -X POST "https://phishing-check-api.onrender.com/check" \
  -H "Content-Type: application/json" \
  -d '{"tekst": "Beste klant, uw bankrekening is geblokkeerd. Bevestig binnen 24 uur uw gegevens via http://kbc-beveiliging.example.com"}'
```

### Voorbeeldantwoord

```json
{
  "label": "verdacht",
  "score": 0.9967,
  "redenen": [
    {
      "code": "tijdsdruk",
      "uitleg": "De tekst zet je onder tijdsdruk, zodat je minder nadenkt.",
      "gevonden": "binnen 24 uur"
    },
    {
      "code": "dreiging",
      "uitleg": "De tekst dreigt met gevolgen, zoals een geblokkeerde account.",
      "gevonden": "geblokkeerd"
    },
    {
      "code": "verificatie_vraag",
      "uitleg": "Je moet je account of identiteit 'bevestigen', een klassieke phishingtruc.",
      "gevonden": "Bevestig binnen 24 uur uw gegevens"
    },
    {
      "code": "nagemaakt_domein",
      "uitleg": "De link gebruikt de naam 'kbc', maar is niet de officiële website.",
      "gevonden": "http://kbc-beveiliging.example.com"
    }
  ],
  "advies": "Klik niet op links en geef geen gegevens door. Controleer het bericht via de officiële website of app van de afzender.",
  "model_kansen": { "legitiem": 0.0033, "spam": 0.0017, "fraude": 0.9951 }
}
```

- `score`: van 0 (lijkt veilig) tot 1 (zeer verdacht). Dit is de kans op spam en fraude samen.
- `redenen`: gevonden signalen. Bij het label `veilig` kan hier ook iets staan. Dat is dan een aandachtspunt, geen bewijs.

### Foutmeldingen

| Code | Wanneer |
|---|---|
| `413` | Het verzoek is groter dan 64 KB |
| `422` | Ongeldige invoer: lege tekst, meer dan 5000 tekens, veld ontbreekt of geen geldige JSON |
| `429` | Te veel verzoeken: wacht een minuut |

## Hoe werkt het?

1. **Validatie:** Pydantic controleert de invoer.
2. **AI-model:** een meertalig taalmodel berekent de kans op `legitiem`, `spam` en `fraude`.
3. **Signalen:** eigen regels zoeken bekende trucs, zoals tijdsdruk, vragen naar wachtwoorden en nagemaakte links. Ze leveren de uitleg, want het model geeft enkel een kans.
4. **Oordeel:** `verdacht` vanaf score 0.75, of vanaf 0.5 als er ook minstens twee signalen zijn.

| Bestand | Inhoud |
|---|---|
| `app/main.py` | Webadressen, rate limiting en foutmeldingen |
| `app/schemas.py` | Vorm en controle van verzoek en antwoord |
| `app/model.py` | AI-model laden en gebruiken |
| `app/signalen.py` | Regels die de redenen zoeken |
| `app/beoordeling.py` | Eindoordeel op basis van model en signalen |
| `scripts/maak_klein_model.py` | Model downloaden en verkleinen |
| `tests/test_api.py` | Automatische tests |

### Het model

[Phishing & Scam Detector](https://huggingface.co/Horizon-Labs/phishing-scam-detector-base) van Horizon Labs (licentie Apache 2.0), in de [ONNX-versie](https://huggingface.co/onnx-community/phishing-scam-detector-base-ONNX) van onnx-community. Er is geen betalende API-key nodig.

Het origineel gebruikte ongeveer 700 MB geheugen, terwijl de gratis server er 512 MB heeft. Daarom houdt `scripts/maak_klein_model.py` enkel de 86.057 meest gebruikte woordstukjes in het Latijnse alfabet over, van de 256.000. In een belastingstest bleef de API daarna onder 350 MB.

## Hoe goed werkt het?

Getest op 600 Engelse e-mails uit de openbare [phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset). Deze mails zijn niet gebruikt om de drempels te kiezen.

| | Resultaat |
|---|---|
| Phishing/spam herkend | 281 van 300 (93,7%) |
| Gewone mails onterecht verdacht | 22 van 300 (7,3%) |
| Totaal juist | 93,2% |

Op 47 zelfgemaakte voorbeelden (Nederlands, Engels en Frans) waren er 46 juist. Die set is klein en werd ook tijdens de ontwikkeling gebruikt, dus dat cijfer is enkel een indicatie.

### Beperkingen

- De testmails zijn vrij oud en Engelstalig. Voor recente Nederlandse mails is er geen grote test gedaan.
- Reclame en nieuwsbrieven kunnen als `verdacht` gelden, omdat spam meetelt in de score.
- De API ziet enkel tekst, niet de afzender, bijlagen of de website achter een link.
- Het label `veilig` is dus geen garantie. Controleer bij twijfel altijd de afzender.

## Beveiliging en privacy

- **Rate limiting:** maximaal 10 verzoeken per minuut per bezoeker en 60 per minuut in totaal.
- **Invoercontrole:** lege, te lange of verkeerd opgebouwde verzoeken worden geweigerd.
- **Vaste modelversie:** het script controleert de SHA-256-vingerafdruk van elk gedownload bestand.
- **Privacy:** de API bewaart geen teksten. Stuur toch geen vertrouwelijke gegevens mee.

## Zelf draaien

Nodig: Python 3.13.

```bash
git clone https://github.com/HassanParvaiz/phishing-check-api
cd phishing-check-api
pip install -r requirements-dev.txt
python scripts/maak_klein_model.py   # downloadt ongeveer 340 MB
uvicorn app.main:app --reload        # open http://localhost:8000/docs
python -m pytest                     # tests uitvoeren
```

## Online zetten op Render

`render.yaml` bevat alle instellingen. Kies in Render **New > Blueprint** en selecteer deze repository.

## Over dit project

Gemaakt door Hassan Parvaiz, student aan de Erasmushogeschool Brussel (EhB), voor de challenge *API Demo* van het Competentie Portfolio. Ontwikkeld met hulp van de AI-assistent Claude.
