"""Downloadt het open AI-model en maakt het klein genoeg voor een gratis server.

Het originele model kent 256.000 woordstukjes uit tientallen talen en alfabetten
en heeft ongeveer 700 MB geheugen nodig. De gratis Render-server heeft er 512 MB.
Dit script houdt enkel de meest gebruikte woordstukjes in het Latijnse alfabet over
(Nederlands, Engels, Frans, ...). Al de rest van het model blijft hetzelfde.

Gebruik:  python scripts/maak_klein_model.py
"""

import hashlib
import json
import re
import tempfile
import urllib.request
from pathlib import Path

import numpy as np
import onnx
from onnx import numpy_helper

BRON = "onnx-community/phishing-scam-detector-base-ONNX"
VERSIE = "56c77405dd5ff83f16e895a9b6e65ea4903be0a0"  # vaste versie, wijzigt nooit
DOEL = Path(__file__).resolve().parent.parent / "model"

# Vingerafdruk van elk bestand: zo weten we zeker dat er niets aan veranderd is.
BESTANDEN = {
    "onnx/model_int8.onnx": "19cdcc308b7b2386d4b9058b9a9d039110b80537671b32d91610f4a76ee5dc6d",
    "tokenizer.json": "e7322a5d841fcfe921a2457104f85e5bfd2fbb03cdbbe495ce6c04365b9f670a",
}

AANTAL_WOORDSTUKJES = 256_000
MEEST_GEBRUIKT = 100_000  # een laag nummer betekent: komt vaker voor


def download(naam: str, map_: Path) -> Path:
    url = f"https://huggingface.co/{BRON}/resolve/{VERSIE}/{naam}"
    pad = map_ / Path(naam).name
    print("Downloaden:", url, flush=True)
    controle = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as antwoord, open(pad, "wb") as f:
        while blok := antwoord.read(1 << 20):
            f.write(blok)
            controle.update(blok)
    if controle.hexdigest() != BESTANDEN[naam]:
        raise SystemExit(f"Controle mislukt: {naam} is niet het verwachte bestand.")
    return pad


def is_latijns(stukje: str) -> bool:
    return all(
        ord(t) < 0x250                    # Latijnse letters, cijfers en leestekens
        or 0x2000 <= ord(t) <= 0x20CF     # aanhalingstekens, streepjes, €-teken
        or t in "▁™"                      # ▁ is hoe de tokenizer een spatie schrijft
        or 0x2600 <= ord(t) <= 0x27BF or 0x1F300 <= ord(t) <= 0x1FAFF  # emoji
        for t in stukje
    )


def verklein_tokenizer(pad: Path) -> tuple[dict, list[int]]:
    data = json.loads(pad.read_text(encoding="utf-8"))
    model, woorden = data["model"], data["model"]["vocab"]
    speciaal = {t["content"] for t in data["added_tokens"] if t["special"]}

    def houden(stukje: str, nummer: int) -> bool:
        if stukje in speciaal or re.fullmatch(r"<0x[0-9A-F]{2}>", stukje):
            return True  # met de <0x..>-stukjes kan elk ander teken nog gelezen worden
        if re.fullmatch(r"<unused\d+>", stukje) or not is_latijns(stukje):
            return False
        return nummer < MEEST_GEBRUIKT or len(stukje) == 1

    over = {s: n for s, n in woorden.items() if houden(s, n)}
    oude_nummers = sorted(over.values())
    nieuw = {oud: i for i, oud in enumerate(oude_nummers)}

    model["vocab"] = {s: nieuw[n] for s, n in sorted(over.items(), key=lambda x: x[1])}
    model["merges"] = [
        [a, b] for a, b in model["merges"] if a in over and b in over and a + b in over
    ]
    data["added_tokens"] = [
        {**t, "id": nieuw[t["id"]]} for t in data["added_tokens"] if t["special"]
    ]
    for t in data["post_processor"]["special_tokens"].values():
        t["ids"] = [nieuw[i] for i in t["ids"]]
    data["truncation"] = None
    return data, oude_nummers


def verklein_model(pad: Path, oude_nummers: list[int]) -> onnx.ModelProto:
    model = onnx.load(str(pad))
    aangepast = 0
    for tabel in model.graph.initializer:
        # De tabel met één rij per woordstukje: enkel de rijen houden die we nodig hebben.
        if len(tabel.dims) == 2 and tabel.dims[0] == AANTAL_WOORDSTUKJES:
            rijen = np.ascontiguousarray(numpy_helper.to_array(tabel)[oude_nummers])
            tabel.CopyFrom(numpy_helper.from_array(rijen, tabel.name))
            aangepast += 1
    if aangepast != 1:
        raise SystemExit("Onverwachte opbouw van het model.")
    return model


def main() -> None:
    DOEL.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tijdelijk:
        tijdelijk = Path(tijdelijk)
        tokenizer, nummers = verklein_tokenizer(download("tokenizer.json", tijdelijk))
        model = verklein_model(download("onnx/model_int8.onnx", tijdelijk), nummers)

    (DOEL / "tokenizer.json").write_text(
        json.dumps(tokenizer, ensure_ascii=False, separators=(",", ":")), encoding="utf-8"
    )
    # De gewichten in een apart bestand: dan hoeft de server ze niet dubbel te laden.
    (DOEL / "model.data").unlink(missing_ok=True)
    onnx.save(model, str(DOEL / "model.onnx"), save_as_external_data=True,
              all_tensors_to_one_file=True, location="model.data", size_threshold=1024)
    totaal = sum(p.stat().st_size for p in DOEL.iterdir()) / 1e6
    print(f"Klaar: {len(nummers)} van {AANTAL_WOORDSTUKJES} woordstukjes, {totaal:.0f} MB")


if __name__ == "__main__":
    main()
