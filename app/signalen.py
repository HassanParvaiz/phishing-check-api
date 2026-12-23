"""Zoekt herkenbare phishing-signalen in een tekst.

Het AI-model geeft enkel een kans, geen uitleg. Deze regels leveren de uitleg:
elke regel zoekt één bekende truc (tijdsdruk, vragen naar gegevens, ...) in het
Nederlands, Engels en Frans. De regels zijn dus een hulpmiddel naast het model,
ze tonen niet hoe het model zelf "denkt".
"""

import re
from urllib.parse import urlsplit

_LINK = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)

# Een zin als "je wachtwoord is gewijzigd" is geen vraag. Er moet ook een werkwoord
# in de zin staan dat je iets laat doorgeven, zoals "vul in" of "enter".
_VRAAGT = re.compile(
    r"\b(geef|geven|vul|stuur|bevestig|deel|voer|enter|provide|send|confirm|submit|fill|"
    r"verify|update|entrez|envoyez|confirmez|donnez|saisissez|indiquez)\b", re.IGNORECASE
)
# Zinnen als "geef nooit je pincode door" zijn een waarschuwing, geen vraag.
_ONTKENNING = re.compile(
    r"\b(nooit|niet|geen|never|do not|don't|not|jamais|pas)\b", re.IGNORECASE
)

_INKORTERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "rb.gy", "goo.gl",
}

# Merknaam -> echte domeinen. Staat het merk in een ander domein, dan is dat verdacht.
_MERKEN = {
    "kbc": ("kbc.be", "kbc.com"),
    "belfius": ("belfius.be",),
    "bnpparibas": ("bnpparibasfortis.be", "bnpparibas.com"),
    "argenta": ("argenta.be",),
    "itsme": ("itsme-id.com", "itsme.be"),
    "bpost": ("bpost.be", "bpostgroup.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "microsoft": ("microsoft.com", "microsoftonline.com"),
    "netflix": ("netflix.com",),
    "amazon": ("amazon.com", "amazon.com.be", "amazon.nl", "amazon.fr", "amazon.de"),
    "usps": ("usps.com",),
    "dhl": ("dhl.com", "dhl.be"),
}

# code, uitleg, patroon
_REGELS = [
    (
        "tijdsdruk",
        "De tekst zet je onder tijdsdruk, zodat je minder nadenkt.",
        r"\b(dringend|onmiddellijk|binnen (?:de )?\d+ ?(?:uur|u|dagen)|verloopt vandaag|"
        r"laatste (?:kans|herinnering)|urgent(?:ly)?|immediately|within \d+ ?(?:hours?|days?)|"
        r"expires? today|final notice|act now|imm[ée]diatement|sous \d+ ?(?:heures|h|jours)|"
        r"dans les \d+ ?(?:heures|h)|expire aujourd'hui)\b",
    ),
    (
        "dreiging",
        "De tekst dreigt met gevolgen, zoals een geblokkeerde account.",
        r"\b(geblokkeerd|afgesloten|opgeschort|geschorst|verwijderd worden|gerechtelijke stappen|"
        r"suspended|permanently closed|deactivated|account will be (?:closed|deleted|blocked)|legal action|"
        r"suspendu|bloqué|d[ée]sactivé|poursuites)\b",
    ),
    (
        "gevoelige_gegevens",
        "Er wordt gevraagd naar gevoelige gegevens. Een echte organisatie doet dat niet via een bericht.",
        r"\b(wachtwoord|pincode|kaartnummer|kredietkaart\w*|bankgegevens|beveiligingscode|"
        r"password|credentials|pin code|credit card|(?:bank )?card number|security code|"
        r"bank account details|social security number|mot de passe|code pin|num[ée]ro de carte|"
        r"carte de cr[ée]dit|coordonn[ée]es bancaires)\b",
    ),
    (
        "verificatie_vraag",
        "Je moet je account of identiteit 'bevestigen', een klassieke phishingtruc.",
        r"\b((?:bevestig|verifieer|controleer|update)\w*(?: \w+){0,3} "
        r"(?:uw|je|jouw) (?:\w+ )?(?:gegevens|account|identiteit|rekening)|"
        r"(?:verify|confirm|update|validate) your (?:\w+ )?(?:account|identity|details|information|credentials)|"
        r"(?:v[ée]rifie[rz]|confirme[rz]) (?:votre|vos) (?:compte|identit[ée]|informations|donn[ée]es))\b",
    ),
    (
        "betaling",
        "Er wordt gevraagd om geld, een overschrijving of cadeaubonnen.",
        r"\b(betaal|overschrijven|overschrijving|verzendkosten|douanekosten|cadeaubon(?:nen)?|"
        r"wire transfer|gift cards?|redelivery fee|pay (?:the|a|shipping)|"
        r"virement|frais de (?:livraison|douane)|cartes? cadeaux?)\b",
    ),
    (
        "te_mooi",
        "De tekst belooft een prijs of geld dat je niet verwacht.",
        r"\b(gewonnen|winnaar|proficiat|gefeliciteerd|terugbetaling van|you have won|winner|"
        r"claim your (?:prize|reward)|million (?:dollars|euros?|usd)|vous avez gagné|remboursement de)\b",
    ),
    (
        "nieuw_nummer",
        "Iemand beweert een bekende te zijn met een nieuw nummer (vriend-in-noodfraude).",
        r"\b(nieuw(?:e)? (?:nummer|gsm-nummer|telefoonnummer)|tijdelijk (?:mijn )?nummer|"
        r"(?:gsm|telefoon) is (?:kapot|gestolen|gevallen)|my new number|phone is broken|"
        r"nouveau num[ée]ro)\b",
    ),
    (
        "geheimhouding",
        "Je mag niemand inlichten of niet terugbellen, zodat je het niet kan controleren.",
        r"\b(niemand (?:anders )?inlichten|bel (?:me )?niet|kan niet (?:bellen|opnemen)|"
        r"keep this confidential|email only|do not tell anyone|n'en parle[rz] à personne)\b",
    ),
]
_REGELS = [(c, u, re.compile(p, re.IGNORECASE)) for c, u, p in _REGELS]


def _vraagt_om_gegevens(tekst: str, start: int, einde: int) -> bool:
    """Vraagt de zin rond de vondst echt om die gegevens?"""
    begin = max(tekst.rfind(t, 0, start) for t in ".!?\n") + 1
    stops = [i for t in ".!?\n" if (i := tekst.find(t, einde)) != -1]
    zin = tekst[begin:min(stops, default=len(tekst))]
    return bool(_VRAAGT.search(zin)) and not _ONTKENNING.search(zin)


def _controleer_link(link: str) -> tuple[str, str] | None:
    """Geeft (code, uitleg) terug als een link er verdacht uitziet."""
    try:
        url = urlsplit(link if "://" in link else "http://" + link)
        host = (url.hostname or "").lower().removeprefix("www.")
    except ValueError:
        return "vreemde_link", "De link is ongeldig opgebouwd."
    if re.fullmatch(r"[\d.]+", host):
        return "ip_link", "De link gaat naar een IP-adres in plaats van een gewone websitenaam."
    if "xn--" in host:
        return "vreemde_link", "De websitenaam gebruikt speciale tekens die op gewone letters lijken."
    if host in _INKORTERS:
        return "verkorte_link", "De link is ingekort, waardoor je niet ziet waar hij naartoe gaat."
    delen = re.split(r"[.-]", host)
    for merk, echte in _MERKEN.items():
        if merk in delen and not any(host == d or host.endswith("." + d) for d in echte):
            return "nagemaakt_domein", f"De link gebruikt de naam '{merk}', maar is niet de officiële website."
    if url.scheme == "http" and "://" in link:
        return "onveilige_link", "De link gebruikt http in plaats van het beveiligde https."
    return None


def zoek_signalen(tekst: str) -> list[dict]:
    """Geeft een lijst met gevonden signalen: code, uitleg en het stukje tekst."""
    signalen = []
    # Links apart bekijken, zodat woorden binnen een link niet meetellen als gewone tekst.
    zonder_links = _LINK.sub(" ", tekst)
    for code, uitleg, patroon in _REGELS:
        for m in patroon.finditer(zonder_links):
            if code == "gevoelige_gegevens" and not _vraagt_om_gegevens(
                zonder_links, m.start(), m.end()
            ):
                continue
            signalen.append({"code": code, "uitleg": uitleg, "gevonden": m.group(0)})
            break  # één voorbeeld per regel is genoeg

    gezien = set()
    for link in _LINK.findall(tekst):
        link = link.rstrip(".,;:!?")
        resultaat = _controleer_link(link)
        if resultaat and resultaat[0] not in gezien:
            gezien.add(resultaat[0])
            signalen.append(
                {"code": resultaat[0], "uitleg": resultaat[1], "gevonden": link[:200]}
            )
    return signalen
