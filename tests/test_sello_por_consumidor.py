"""0.5.0 · sello por consumidor (#1124 E2 A · #1129 A).

El contrato lo fija `cortex-flux/flux/cortex_flux/gateway.py` y lo verifica la base de las pills
(`pills.registrar_escaneo`). Aquí se comprueba byte a byte contra una copia literal de aquella
referencia: si alguien cambia la derivación o el formato en un lado, esto se pone en rojo.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from app.security import derivar_clave, kid_de, sellar_consumidor, verify_seal
from tests.test_portero_861 import KEY, TOKEN, client  # noqa: F401  (fixture)


# ── copia literal de cortex_flux/gateway.py (referencia del consumidor) ───────
def _ref_derivar(maestra: bytes, consumidor: str = "pills") -> bytes:
    prk = hmac.new(b"\0" * 32, maestra, hashlib.sha256).digest()
    return hmac.new(prk, f"gw-sello:{consumidor}".encode() + b"\x01", hashlib.sha256).digest()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _verifica_como_la_bd(clave_derivada: bytes, sello: str) -> dict:
    """Lo que hace `pills.registrar_escaneo`: HMAC de la parte 1 TAL CUAL (texto base64url)."""
    carga, firma = sello.split(".")
    assert hmac.compare_digest(hmac.new(clave_derivada, carga.encode(), hashlib.sha256).digest(), _b64d(firma))
    return json.loads(_b64d(carga))


def test_la_derivacion_es_la_del_consumidor() -> None:
    assert derivar_clave(KEY, "pills") == _ref_derivar(KEY, "pills")
    assert derivar_clave(KEY, "pills") != derivar_clave(KEY, "comms")
    assert len(derivar_clave(KEY, "pills")) == 32


def test_el_sello_lo_verifica_la_clave_derivada_y_no_otra() -> None:
    sha = hashlib.sha256(b"hola").hexdigest()
    sello, kid = sellar_consumidor(KEY, "pills", sha, 4, "text/plain", "limpio", {"malware": "pass"},
                                   24, "scan-x", ahora=1_700_000_000)
    d = _verifica_como_la_bd(_ref_derivar(KEY, "pills"), sello)
    assert d == {"v": 1, "kid": kid, "consumidor": "pills", "sha256": sha, "bytes": 4,
                 "mime": "text/plain", "veredicto": "limpio", "checks": {"malware": "pass"},
                 "sealed_at": 1_700_000_000, "exp": 1_700_000_000 + 86400, "scan_id": "scan-x"}
    assert kid == kid_de(KEY) and KEY.hex() not in kid
    # con la clave de otro consumidor, o con la maestra, no cuadra
    carga, firma = sello.split(".")
    for otra in (_ref_derivar(KEY, "comms"), KEY):
        assert hmac.new(otra, carga.encode(), hashlib.sha256).digest() != _b64d(firma)


def test_scan_attachment_da_sello_al_consumidor_identificado(client) -> None:  # noqa: F811
    datos = b"Contrato de arras firmado, texto plano."
    r = client.post("/gateway/scan-attachment", files={"file": ("arras.txt", datos)},
                    data={"source_id": "a1"}, headers={"X-SG-Token": TOKEN})
    j = r.json()
    assert r.status_code == 200 and j["consumer"] == "canario"
    d = _verifica_como_la_bd(_ref_derivar(KEY, "canario"), j["sello_consumidor"])
    assert d["sha256"] == hashlib.sha256(datos).hexdigest() and d["bytes"] == len(datos)
    assert d["consumidor"] == "canario" and d["kid"] == j["sello_kid"] == kid_de(KEY)
    assert d["veredicto"] == ("limpio" if j["verdict"] == "pass" else "rechazado")
    assert d["mime"] == "text/plain" and d["checks"] == j["checks"]
    # el sello de siempre sigue saliendo igual
    if j["verdict"] == "pass":
        assert verify_seal(KEY, j["seal_hmac"])[0]


def test_anonimo_no_recibe_sello_de_consumidor(client) -> None:  # noqa: F811
    r = client.post("/gateway/scan-attachment", files={"file": ("a.txt", b"hola")}, data={"source_id": "a2"})
    j = r.json()
    assert j["consumer"] == "anonimo" and j["sello_consumidor"] is None and j["sello_kid"] is None


def test_lo_rechazado_tambien_se_sella_como_rechazado(client) -> None:  # noqa: F811
    exe = b"MZ" + b"\0" * 200
    r = client.post("/gateway/scan-attachment", files={"file": ("x.exe", exe)},
                    data={"source_id": "a3"}, headers={"X-SG-Token": TOKEN})
    j = r.json()
    assert j["verdict"] == "fail" and j["seal_hmac"] is None
    d = _verifica_como_la_bd(_ref_derivar(KEY, "canario"), j["sello_consumidor"])
    assert d["veredicto"] == "rechazado" and d["sha256"] == hashlib.sha256(exe).hexdigest()
