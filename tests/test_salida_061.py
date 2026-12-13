"""0.6.1 · Lectura con IA en producción (Bridge «lectura-con-ia-configurador-261213» A).

Consumidor `flux-lectura` con tope mensual por empresa, `GET /salida/gasto` para el lector
`projects-gasto`, cota previa con tokens visuales y DLP de secretos. Falso de Anthropic, nunca la API.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import zlib
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main as gw
from app.auth import hash_token
from app.guards.dlp import scan_dlp, scan_secretos
from app.salida import (ENV_CLAVE, Estimacion, Inspeccion, LibroGasto, Salida, clave_periodo,
                        coste_maximo_usd, dimensiones_imagen, estimar_tokens_entrada, leer_config,
                        paginas_pdf, tokens_imagen)
from tests.test_portero_861 import FakeGuard, _settings
from tests.test_salida_anthropic import CLAVE_FALSA, FalsoAnthropic

TOK_FL = "tok-flux-lectura-" + "d" * 40
TOK_FM = "tok-flux-medicion-" + "b" * 40
TOK_PG = "tok-projects-gasto-" + "e" * 40
MODELO = "claude-haiku-5-5"
URL = "/salida/anthropic/v1/messages"
CONFIG_REAL = Path(__file__).resolve().parent.parent / "config" / "salida.toml"


@pytest.fixture()
def entorno(tmp_path: Path, monkeypatch):
    (tmp_path / "consumers.tokens").write_text(
        f"flux-lectura {hash_token(TOK_FL)}\nflux-medicion {hash_token(TOK_FM)}\n"
        f"projects-gasto {hash_token(TOK_PG)}\n")
    # la config REAL del repo, apuntando al falso
    cfg = CONFIG_REAL.read_text().replace('url_anthropic = "https://api.anthropic.com"',
                                          'url_anthropic = "https://anthropic.falso"')
    (tmp_path / "salida.toml").write_text(cfg)
    monkeypatch.setenv(ENV_CLAVE, CLAVE_FALSA)
    falso = FalsoAnthropic()
    gw._state.clear()
    gw._state.update(gw.build_components(_settings(tmp_path)))
    gw._state["prompt_guard"] = FakeGuard()
    gw._state["salida"] = Salida(str(tmp_path / "salida.toml"), str(tmp_path / "gasto.json"),
                                 transport=httpx.MockTransport(falso))
    gw.limiter.enabled = False
    yield TestClient(gw.app), falso, tmp_path
    gw._state.clear()
    gw.limiter.enabled = True


def _post(c, cuerpo=None, token=TOK_FL, empresa: str | None = "MSN"):
    h = {"x-api-key": token, "anthropic-version": "2023-06-01"}
    if empresa is not None:
        h["X-SG-Empresa"] = empresa
    cuerpo = cuerpo or {"model": MODELO, "max_tokens": 1024,
                        "messages": [{"role": "user", "content": "Lee la factura. NIF 12345678Z."}]}
    return c.post(URL, json=cuerpo, headers=h)


def _png(ancho: int, alto: int, relleno: int = 0) -> bytes:
    ihdr = struct.pack(">IIBBBBB", ancho, alto, 8, 2, 0, 0, 0)
    trozo = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))  # noqa: E731
    return b"\x89PNG\r\n\x1a\n" + trozo(b"IHDR", ihdr) + trozo(b"IDAT", os.urandom(relleno)) + trozo(b"IEND", b"")


# ───────────────────────────────────────────── la config del repo es válida
def test_config_del_repo() -> None:
    cfg = leer_config(str(CONFIG_REAL))
    assert cfg.eur_por_usd == 0.95
    fl = cfg.consumidores["flux-lectura"]
    assert fl.modelos == {MODELO} and fl.empresas == {e: 20.0 for e in ("KUG", "MSN", "MAN", "TSC", "TPL", "PWF")}
    assert "nif" not in fl.dlp_bloquear and "secreto" in fl.dlp_bloquear and "card" in fl.dlp_bloquear
    assert cfg.lectores == {"projects-gasto": frozenset({"flux-lectura"})}
    assert "projects-gasto" not in cfg.consumidores


# ───────────────────────────────────────────── empresa
def test_sin_empresa_400_y_empresa_ajena_403(entorno) -> None:
    c, falso, _ = entorno
    assert _post(c, empresa=None).status_code == 400
    r = _post(c, empresa="ACME")
    assert r.status_code == 403 and "ACME" in r.json()["error"]["message"]
    assert falso.peticiones == []


def test_cuenta_por_empresa_y_mes(entorno) -> None:
    c, falso, tmp = entorno
    r = _post(c, empresa="msn")                 # se normaliza a mayúsculas
    assert r.status_code == 200 and r.headers["X-SG-Empresa"] == "MSN"
    lib = gw._state["salida"].libro
    mes = clave_periodo("mes")
    assert lib.gastado("flux-lectura@MSN", mes) == pytest.approx(0.0002)    # dólares
    assert lib.llamadas("flux-lectura@MSN", mes) == 1
    assert lib.gastado("flux-lectura@KUG", mes) == 0.0
    assert float(r.headers["X-SG-Coste-EUR"]) == pytest.approx(0.0002 * 0.95)
    assert float(r.headers["X-SG-Tope-EUR"]) == pytest.approx(19.0)


def test_tope_mensual_por_empresa_429(entorno) -> None:
    c, falso, tmp = entorno
    mes = clave_periodo("mes")
    (tmp / "gasto.json").write_text(json.dumps({"v": 2, "gasto": {
        "flux-lectura@MSN": {mes: {"usd": 20.0, "n": 5000}}}}))
    gw._state["salida"].libro = LibroGasto(str(tmp / "gasto.json"))
    r = _post(c, empresa="MSN")
    e = r.json()["error"]
    assert r.status_code == 429 and e["type"] == "tope_gasto_superado" and e["sujeto"] == "MSN"
    assert e["gastado_eur"] == pytest.approx(19.0) and e["tope_eur"] == pytest.approx(19.0) and e["periodo"] == mes
    assert r.headers["x-should-retry"] == "false" and int(r.headers["retry-after"]) > 0
    assert falso.peticiones == []
    # las demás empresas no se ven afectadas
    assert _post(c, empresa="KUG").status_code == 200


def test_el_mes_pasado_no_cuenta(entorno) -> None:
    c, falso, tmp = entorno
    (tmp / "gasto.json").write_text(json.dumps({"v": 2, "gasto": {
        "flux-lectura@MSN": {"2000-01": {"usd": 999.0, "n": 1}}}}))
    gw._state["salida"].libro = LibroGasto(str(tmp / "gasto.json"))
    assert _post(c, empresa="MSN").status_code == 200


# ───────────────────────────────────────────── GET /salida/gasto
def test_gasto_por_empresa_para_el_lector(entorno) -> None:
    c, falso, _ = entorno
    for _ in range(3):
        _post(c, empresa="MSN")
    r = c.get("/salida/gasto", headers={"X-SG-Token": TOK_PG})
    assert r.status_code == 200
    d = r.json()
    assert d["mes"] == clave_periodo("mes") and d["moneda"] == "EUR"
    assert set(d["por_empresa"]) == {"KUG", "MSN", "MAN", "TSC", "TPL", "PWF"}
    msn = d["por_empresa"]["MSN"]
    assert msn["llamadas"] == 3 and msn["gasto"] == pytest.approx(3 * 0.0002 * 0.95)
    assert msn["tope"] == pytest.approx(19.0) and msn["tope_usd"] == 20.0
    assert d["por_empresa"]["KUG"] == {"gasto": 0.0, "llamadas": 0, "tope": 19.0, "gasto_usd": 0.0, "tope_usd": 20.0}
    # otro mes, vacío; mes mal escrito, 400
    assert c.get("/salida/gasto?mes=2000-01", headers={"X-SG-Token": TOK_PG}).json()["por_empresa"]["MSN"]["llamadas"] == 0
    assert c.get("/salida/gasto?mes=2026-13", headers={"X-SG-Token": TOK_PG}).status_code == 400


def test_gasto_sin_token_401_y_no_lector_403(entorno) -> None:
    c, _, _ = entorno
    assert c.get("/salida/gasto").status_code == 401
    assert c.get("/salida/gasto", headers={"X-SG-Token": "tok-malo-" + "x" * 40}).status_code == 401
    assert c.get("/salida/gasto", headers={"X-SG-Token": TOK_FL}).status_code == 403


def test_el_lector_no_puede_salir(entorno) -> None:
    c, falso, _ = entorno
    r = _post(c, token=TOK_PG)
    assert r.status_code == 403 and falso.peticiones == []


# ───────────────────────────────────────────── cota previa con tokens visuales
def test_tokens_imagen() -> None:
    e = Estimacion()
    assert tokens_imagen(1000, 1000, e) == 36 * 36
    assert tokens_imagen(28, 28, e) == 1 and tokens_imagen(29, 28, e) == 2
    # A4 a 300 ppp (2480 × 3508): se reduce a 2576 de lado largo → 66 × 92 = 6072 → techo 4784
    assert tokens_imagen(2480, 3508, e) == 4784
    assert tokens_imagen(0, 0, e) == 4784         # ilegible → techo


def test_dimensiones_de_cabecera() -> None:
    assert dimensiones_imagen(_png(2480, 3508)) == (2480, 3508)
    assert dimensiones_imagen(b"GIF89a" + struct.pack("<HH", 640, 480) + b"\0" * 10) == (640, 480)
    jpeg = (b"\xff\xd8" + b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\0" + b"\0" * 9
            + b"\xff\xc0" + struct.pack(">HBHH", 17, 8, 3508, 2480) + b"\0" * 12)
    assert dimensiones_imagen(jpeg) == (2480, 3508)
    webp = b"RIFF" + b"\0" * 4 + b"WEBPVP8X" + b"\0" * 8 + (1999).to_bytes(3, "little") + (2999).to_bytes(3, "little")
    assert dimensiones_imagen(webp) == (2000, 3000)
    assert dimensiones_imagen(b"no es una imagen") is None


def test_paginas_pdf() -> None:
    pdf = b"%PDF-1.7\n1 0 obj<</Type /Pages /Kids [2 0 R 3 0 R] /Count 2>>endobj\n" \
          b"2 0 obj<</Type /Page>>endobj 3 0 obj<</Type /Page>>endobj"
    assert paginas_pdf(pdf) == 2
    assert paginas_pdf(b"%PDF-1.4 <</Type /Page>> <</Type /Page>> <</Type /Page>>") == 3


def test_cinco_escaneos_a4_caben_y_la_cota_es_realista(entorno) -> None:
    c, falso, _ = entorno
    # cinco «escaneos» A4 a 300 ppp de ~2 MB cada uno: ~13 MB de cuerpo en base64
    paginas = [base64.b64encode(_png(2480, 3508, 2_000_000)).decode() for _ in range(5)]
    cuerpo = {"model": MODELO, "max_tokens": 4096, "messages": [{"role": "user", "content": [
        *({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": d}} for d in paginas),
        {"type": "text", "text": "Extrae emisor, NIF, fecha, base, IVA y total."}]}]}
    falso.usage = {"input_tokens": 5 * 4784 + 30, "output_tokens": 600}
    r = _post(c, cuerpo, empresa="MAN")
    assert r.status_code == 200
    # la cota: 5 × 4784 visuales + texto + sobre, y 4096 de salida → < 1 céntimo (0.6.0: 2,51 €)
    cfg = gw._state["salida"].config.actual()
    insp = Inspeccion(textos=["x" * 45], adjuntos=[{"tipo": "image", "ancho": 2480, "alto": 3508}] * 5)
    tok = estimar_tokens_entrada(insp, cfg.estimacion)
    assert 5 * 4784 < tok < 5 * 4784 + 300
    reserva_eur = coste_maximo_usd(cfg.precios[MODELO], tok, 4096) * cfg.eur_por_usd
    assert reserva_eur < 0.01
    # y lo cobrado es lo real, no la cota
    assert float(r.headers["X-SG-Coste-EUR"]) == pytest.approx((23950 * 0.10 + 600 * 0.50) / 1e6 * 0.95)


def test_con_el_tope_de_flux_medicion_ya_no_se_bloquea(entorno) -> None:
    """El caso que motivó la 0.6.1: 2 € de tope y una petición grande de imágenes."""
    c, falso, _ = entorno
    img = base64.b64encode(_png(2480, 3508, 3_000_000)).decode()
    cuerpo = {"model": MODELO, "max_tokens": 4096, "messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": img}}] * 4}]}
    assert _post(c, cuerpo, token=TOK_FM, empresa=None).status_code == 200


# ───────────────────────────────────────────── DLP de secretos
@pytest.mark.parametrize("texto,tipo", [
    ("clave: sk-ant-api03-" + "A1b2C3d4" * 6, "secreto_anthropic"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\n-----END OPENSSH PRIVATE KEY-----", "secreto_clave_privada"),
    ("AKIAIOSFODNN7EXAMPLE", "secreto_aws"),
    ("ghp_" + "a" * 36, "secreto_github"),
    ("password=Sup3rS3cr3t0!", "secreto_asignacion"),
    ("contraseña: MiClaveLarga2026", "secreto_asignacion"),
    ("api_key=abcdef1234567890", "secreto_asignacion"),
    ("postgres://app:Sup3rClave@db.interna:5432/x", "secreto_url_con_clave"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "secreto_jwt"),
])
def test_secretos_no_salen(entorno, texto, tipo) -> None:
    c, falso, _ = entorno
    r = _post(c, {"model": MODELO, "max_tokens": 64, "messages": [{"role": "user", "content": texto}]})
    assert r.status_code == 403 and tipo in r.json()["error"]["dlp"]
    assert falso.peticiones == []


def test_una_factura_normal_sale(entorno) -> None:
    c, falso, _ = entorno
    factura = ("FACTURA F-2026/0412 · Emisor: Suministros Levante SL, NIF B12345674 · Cliente NIF 12345678Z · "
               "IBAN ES91 2100 0418 4502 0005 1332 · Tel. +34 961 234 567 · admin@levante.es · "
               "Base 1.000,00 € · IVA 21 % 210,00 € · Total 1.210,00 € · Clave: 20260412AB · "
               "TOKEN: 4B7C9D2E11 · Token de pedido: ninguno")
    r = _post(c, {"model": MODELO, "max_tokens": 512, "messages": [{"role": "user", "content": factura}]})
    assert r.status_code == 200


def test_scan_dlp_de_entrada_no_cambia() -> None:
    """Los secretos son sólo de la salida: lo que entra (sellos de COMMS) puntúa igual que en 0.6.0."""
    riesgo, hits = scan_dlp("password=Sup3rS3cr3t0! AKIAIOSFODNN7EXAMPLE")
    assert not any(h["kind"].startswith("secreto") for h in hits)
    assert scan_secretos("AKIAIOSFODNN7EXAMPLE")[0]["matched"].endswith("LE")
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(scan_secretos("AKIAIOSFODNN7EXAMPLE"))


def test_libro_de_la_060_se_migra(tmp_path) -> None:
    """Producción sirvió 0.6.0 con libro v1 (euros a 1,0 €/$ = dólares): no puede quedar ilegible."""
    f = tmp_path / "gasto.json"
    f.write_text(json.dumps({"v": 1, "gasto": {"flux-medicion": {"total": 0.0123}}}))
    lib = LibroGasto(str(f))
    assert lib.error is None and lib.gastado("flux-medicion", "total") == pytest.approx(0.0123)
    lib.cerrar([("flux-medicion", "total", 2.0)], 0.0, 0.001, llamada=True)
    d = json.loads(f.read_text())
    assert d["v"] == 2 and d["gasto"]["flux-medicion"]["total"] == {"usd": pytest.approx(0.0133), "n": 1}
    f.write_text(json.dumps({"v": 7, "gasto": {}}))
    assert LibroGasto(str(f)).error                      # versión desconocida → ilegible (no sale)
