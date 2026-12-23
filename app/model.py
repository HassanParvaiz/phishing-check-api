"""Laadt het AI-model en berekent de kans dat een tekst phishing of spam is."""

import ctypes
import gc
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

MODEL_MAP = Path(__file__).resolve().parent.parent / "model"

VENSTER = 384      # zoveel woordstukjes (tokens) leest het model in één keer
OVERLAP = 64       # vensters overlappen, zodat een zin niet precies doormidden valt
MAX_VENSTERS = 5   # bovengrens, zodat één verzoek de server niet lang kan bezetten

BOS, EOS = 2, 1    # speciale tokens: begin en einde van de tekst


class PhishingModel:
    def __init__(self, map_: Path = MODEL_MAP):
        if not (map_ / "model.onnx").exists():
            raise RuntimeError(
                "Model niet gevonden. Voer eerst uit: python scripts/maak_klein_model.py"
            )
        # De tokenizer knipt tekst in woordstukjes en zet die om in getallen.
        self.tokenizer = Tokenizer.from_file(str(map_ / "tokenizer.json"))
        self.tokenizer.no_truncation()

        # Instellingen om binnen 512 MB geheugen te blijven (gratis Render-server).
        opties = ort.SessionOptions()
        opties.intra_op_num_threads = 1
        opties.enable_cpu_mem_arena = False
        opties.enable_mem_pattern = False
        opties.add_session_config_entry("session.disable_prepacking", "1")
        self.sessie = ort.InferenceSession(
            str(map_ / "model.onnx"), opties, providers=["CPUExecutionProvider"]
        )
        # Alle berekeningen gebeuren in één vaste thread, dus één tegelijk. Met meer threads
        # houdt elke thread zijn eigen geheugen vast en gaan we over de 512 MB.
        self._werker = ThreadPoolExecutor(max_workers=1)
        _geef_geheugen_vrij()

    def _vensters(self, tekst: str) -> list[list[int]]:
        ids = self.tokenizer.encode(tekst, add_special_tokens=False).ids
        ruimte = VENSTER - 2
        stap = ruimte - OVERLAP
        vensters = []
        for start in range(0, max(len(ids), 1), stap):
            vensters.append([BOS, *ids[start:start + ruimte], EOS])
            if start + ruimte >= len(ids) or len(vensters) == MAX_VENSTERS:
                break
        return vensters

    def voorspel(self, tekst: str) -> dict[str, float]:
        """Geeft drie kansen terug die samen 1 zijn: legitiem, spam en fraude."""
        return self._werker.submit(self._bereken, tekst).result()

    def _bereken(self, tekst: str) -> dict[str, float]:
        slechtste = None
        for ids in self._vensters(tekst):
            invoer = np.array([ids], dtype=np.int64)
            logits = self.sessie.run(
                None, {"input_ids": invoer, "attention_mask": np.ones_like(invoer)}
            )[0][0]
            # Softmax: zet de ruwe scores om in kansen.
            e = np.exp(logits - logits.max())
            kansen = e / e.sum()
            # Bij een lange tekst telt het meest verdachte stuk.
            if slechtste is None or kansen[0] < slechtste[0]:
                slechtste = kansen
        return {
            "legitiem": round(float(slechtste[0]), 4),
            "spam": round(float(slechtste[1]), 4),
            "fraude": round(float(slechtste[2]), 4),
        }


def _geef_geheugen_vrij() -> None:
    """Geeft geheugen dat enkel bij het laden nodig was terug aan het systeem."""
    gc.collect()
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except OSError:
        pass  # bestaat enkel op Linux
