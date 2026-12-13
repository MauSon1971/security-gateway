"""0.6.0 · salida controlada a Anthropic (Bridge #1381 A).

Nunca la API real: un FALSO de Anthropic (httpx.MockTransport) que comprueba que le llega la clave
del Gateway y no el token del consumidor, y contesta con `usage` como la Messages API.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main as gw
from app.auth import hash_token
from app.salida import ENV_CLAVE, LibroGasto, Salida, UsoSSE, coste_usd, leer_config
from tests.test_portero_861 import FakeGuard, _settings

TOKEN_FM = "tok-flux-medicion-" + "b" * 40
TOKEN_OTRO = "tok-otro-" + "c" * 40
CLAVE_FALSA = "sk-ant-falsa-de-prueba-0000"
MODELO = "claude-haiku-5-5"

CONFIG = """
[general]
url_anthropic = "https://anthropic.falso"
eur_por_usd = 1.0

[precios."claude-haiku-5-5"]
cache_escritura_x = 2.0
cache_lectura_x = 0.1
tramos = [ { hasta = 100000, entrada = 0.10, salida = 0.50 }, { hasta = 0, entrada = 0.50, salida = 2.50 } ]

[consumidores.flux-medicion]
modelos = ["claude-haiku-5-5"]
tope_eur = 2.0
periodo = "total"
dlp_bloquear = ["card", "secreto"]
herramientas_servidor = false
betas = []
max_tokens = 8192
"""


class FalsoAnthropic:
    def __init__(self, usage: dict | None = None, status: int = 200) -> None:
        self.usage = usage or {"input_tokens": 1000, "output_tokens": 200}
        self.status = status
        self.peticiones: list[httpx.Request] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.peticiones.append(req)
        assert req.url.path == "/v1/messages"
        assert req.headers["x-api-key"] == CLAVE_FALSA
        if self.status != 200:
            return httpx.Response(self.status, json={"type": "error", "error": {"type": "overloaded_error",
                                                                                 "message": "falso"}})
        cuerpo = json.loads(req.content)
        if cuerpo.get("stream"):
            sse = (
                'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","type":"message",'
                '"role":"assistant","model":"%s","content":[],"stop_reason":null,"stop_sequence":null,'
                '"usage":{"input_tokens":%d,"output_tokens":1}}}\n\n'
                'event: content_block_start\ndata: {"type":"content_block_start","index":0,'
                '"content_block":{"type":"text","text":""}}\n\n'
                'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,'
                '"delta":{"type":"text_delta","text":"hola"}}\n\n'
                'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
                'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn",'
                '"stop_sequence":null},"usage":{"output_tokens":%d}}\n\n'
                'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            ) % (cuerpo["model"], self.usage["input_tokens"], self.usage["output_tokens"])
            return httpx.Response(200, content=sse.encode(), headers={"content-type": "text/event-stream",
                                                                      "request-id": "req_falso"})
        return httpx.Response(200, headers={"request-id": "req_falso"}, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": cuerpo["model"],
            "content": [{"type": "text", "text": "hola"}], "stop_reason": "end_turn",
            "stop_sequence": None, "usage": self.usage})


@pytest.fixture()
def entorno(tmp_path: Path, monkeypatch):
    (tmp_path / "consumers.tokens").write_text(
        f"flux-medicion {hash_token(TOKEN_FM)}\notro {hash_token(TOKEN_OTRO)}\n")
    (tmp_path / "salida.toml").write_text(CONFIG)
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


def _cuerpo(**kw) -> dict:
    d = {"model": MODELO, "max_tokens": 256, "messages": [{"role": "user", "content": "Lee esta factura."}]}
    d.update(kw)
    return d


URL = "/salida/anthropic/v1/messages"


def _post(c: TestClient, cuerpo: dict, token: str | None = TOKEN_FM, **h):
    cab = {"anthropic-version": "2023-06-01", **h}
    if token:
        cab["x-api-key"] = token
    return c.post(URL, json=cuerpo, headers=cab)


# ───────────────────────────────────────────── identidad y listas blancas
def test_anonimo_401_y_no_sale(entorno) -> None:
    c, falso, _ = entorno
    r = _post(c, _cuerpo(), token=None)
    assert r.status_code == 401 and r.json()["error"]["type"] == "authentication_error"
    r = _post(c, _cuerpo(), token="tok-que-no-existe-" + "z" * 40)
    assert r.status_code == 401
    assert falso.peticiones == []


def test_consumidor_sin_permiso_de_salida_403(entorno) -> None:
    c, falso, _ = entorno
    r = _post(c, _cuerpo(), token=TOKEN_OTRO)
    assert r.status_code == 403 and "otro" in r.json()["error"]["message"]
    assert falso.peticiones == []


def test_modelo_fuera_de_lista_403(entorno) -> None:
    c, falso, _ = entorno
    r = _post(c, _cuerpo(model="claude-opus-5-5"))
    assert r.status_code == 403 and "lista blanca" in r.json()["error"]["message"]
    assert falso.peticiones == []


def test_max_tokens_por_encima_del_tope_400(entorno) -> None:
    c, falso, _ = entorno
    assert _post(c, _cuerpo(max_tokens=100_000)).status_code == 400
    assert falso.peticiones == []


# ───────────────────────────────────────────── clave
def test_sin_clave_503(entorno, monkeypatch) -> None:
    c, falso, _ = entorno
    monkeypatch.delenv(ENV_CLAVE)
    r = _post(c, _cuerpo())
    assert r.status_code == 503
    msg = r.json()["error"]["message"]
    assert ENV_CLAVE in msg and "rotate.sh" in msg
    assert falso.peticiones == []
    assert c.get("/health").json()["componentes"]["salida_anthropic"]["clave_cargada"] is False


def test_la_clave_ni_entra_ni_sale(entorno, caplog) -> None:
    c, falso, _ = entorno
    caplog.set_level(logging.INFO)
    r = _post(c, _cuerpo())
    assert r.status_code == 200
    req = falso.peticiones[0]
    # a Anthropic le llega la clave del Gateway, nunca el token del consumidor
    assert req.headers["x-api-key"] == CLAVE_FALSA
    assert TOKEN_FM not in str(req.headers) and "x-sg-token" not in req.headers
    # al consumidor no vuelve la clave, ni queda en el log ni en /health
    assert CLAVE_FALSA not in r.text and CLAVE_FALSA not in str(r.headers)
    assert CLAVE_FALSA not in caplog.text
    salud = c.get("/health").json()["componentes"]["salida_anthropic"]
    assert salud["clave_cargada"] is True and CLAVE_FALSA not in json.dumps(salud)


# ───────────────────────────────────────────── ida y vuelta, coste y registro
def test_reenvia_y_cuenta_el_coste(entorno, caplog) -> None:
    c, falso, tmp = entorno
    caplog.set_level(logging.INFO)
    r = _post(c, _cuerpo())
    assert r.status_code == 200 and r.json()["content"][0]["text"] == "hola"
    # 1000 × 0,10 $/MTok + 200 × 0,50 $/MTok = 0,0002 $ → 0,0002 € (eur_por_usd = 1)
    assert float(r.headers["X-SG-Coste-EUR"]) == pytest.approx(0.0002)
    assert float(r.headers["X-SG-Gasto-EUR"]) == pytest.approx(0.0002)
    assert r.headers["request-id"] == "req_falso"
    assert json.loads((tmp / "gasto.json").read_text())["gasto"]["flux-medicion"]["total"]["usd"] == pytest.approx(0.0002)
    rec = [x for x in caplog.records if getattr(x, "event", "") == "salida_anthropic"][-1]
    assert (rec.consumer, rec.modelo, rec.veredicto) == ("flux-medicion", MODELO, "ok")
    assert rec.tokens["input_tokens"] == 1000 and rec.tokens["output_tokens"] == 200
    assert rec.coste_eur == pytest.approx(0.0002) and isinstance(rec.latency_ms, int)
    # sin contenido en el registro
    assert "factura" not in caplog.text.lower().replace("salida_anthropic", "")


def test_el_cuerpo_sale_tal_cual(entorno) -> None:
    c, falso, _ = entorno
    cuerpo = _cuerpo(system="Eres un lector de facturas.", temperature=None)
    cuerpo.pop("temperature")
    _post(c, cuerpo)
    assert json.loads(falso.peticiones[0].content) == cuerpo
    assert falso.peticiones[0].headers["anthropic-version"] == "2023-06-01"


def test_coste_por_tramos_y_cache() -> None:
    cfg = leer_config_desde(CONFIG)
    pr = cfg.precios[MODELO]
    assert coste_usd(pr, {"input_tokens": 100_000, "output_tokens": 0}) == pytest.approx(0.01)
    # más de 100.000 tokens de prompt → segundo tramo
    assert coste_usd(pr, {"input_tokens": 100_001, "output_tokens": 0}) == pytest.approx(100_001 * 0.5e-6)
    u = {"input_tokens": 10, "output_tokens": 0, "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 1000}
    assert coste_usd(pr, u) == pytest.approx((10 * 0.1 + 1000 * 0.1 * 2 + 1000 * 0.1 * 0.1) / 1e6)


def leer_config_desde(texto: str, tmp: Path | None = None):
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
        fh.write(texto)
    return leer_config(fh.name)


# ───────────────────────────────────────────── tope
def test_tope_superado_429_con_el_gasto(entorno) -> None:
    c, falso, tmp = entorno
    # ya gastados 1,9999 € de 2 €
    (tmp / "gasto.json").write_text(json.dumps({"v": 2, "gasto": {"flux-medicion": {"total": {"usd": 1.9999, "n": 9}}}}))
    gw._state["salida"].libro = LibroGasto(str(tmp / "gasto.json"))
    r = _post(c, _cuerpo(max_tokens=1000))       # cota 0,0005 $ de salida: no cabe
    assert r.status_code == 429 and r.headers["x-should-retry"] == "false"
    e = r.json()["error"]
    assert e["type"] == "tope_gasto_superado" and e["gastado_eur"] == pytest.approx(1.9999) and e["tope_eur"] == 2.0
    assert falso.peticiones == []
    # y del todo superado
    (tmp / "gasto.json").write_text(json.dumps({"v": 2, "gasto": {"flux-medicion": {"total": {"usd": 2.0, "n": 10}}}}))
    gw._state["salida"].libro = LibroGasto(str(tmp / "gasto.json"))
    r = _post(c, _cuerpo(max_tokens=1))
    assert r.status_code == 429 and "superado" in r.json()["error"]["message"]
    assert falso.peticiones == []


def test_el_tope_no_se_rebasa_peticion_a_peticion(entorno) -> None:
    c, falso, tmp = entorno
    (tmp / "salida.toml").write_text(CONFIG.replace("tope_eur = 2.0", "tope_eur = 0.005"))
    gw._state["salida"] = Salida(str(tmp / "salida.toml"), str(tmp / "gasto.json"),
                                 transport=httpx.MockTransport(falso))
    falso.usage = {"input_tokens": 500, "output_tokens": 4000}      # 0,00205 $ cada una
    codigos = [_post(c, _cuerpo(max_tokens=4000)).status_code for _ in range(4)]
    # la 3.ª ya no cabe: 0,0041 gastado + hasta 0,002 de esta > 0,005
    assert codigos == [200, 200, 429, 429]
    g = gw._state["salida"].libro.gastado("flux-medicion", "total")
    assert g == pytest.approx(0.0041) and g <= 0.005
    # el gasto sobrevive a un reinicio (otro libro sobre el mismo fichero)
    assert LibroGasto(str(tmp / "gasto.json")).gastado("flux-medicion", "total") == pytest.approx(0.0041)


def test_libro_ilegible_no_deja_salir(entorno) -> None:
    c, falso, tmp = entorno
    (tmp / "gasto.json").write_text("{esto no es json")
    gw._state["salida"].libro = LibroGasto(str(tmp / "gasto.json"))
    assert _post(c, _cuerpo()).status_code == 503 and falso.peticiones == []


def test_error_de_anthropic_no_cobra(entorno) -> None:
    c, falso, _ = entorno
    falso.status = 529
    r = _post(c, _cuerpo())
    assert r.status_code == 529 and r.json()["error"]["type"] == "overloaded_error"
    assert gw._state["salida"].libro.gastado("flux-medicion", "total") == 0.0
    assert gw._state["salida"].libro.reservado("flux-medicion", "total") == 0.0


# ───────────────────────────────────────────── controles de lo saliente
def test_dlp_bloquea_lo_que_dice_la_politica(entorno) -> None:
    c, falso, _ = entorno
    r = _post(c, _cuerpo(messages=[{"role": "user", "content": "Pago con 4111 1111 1111 1111"}]))
    assert r.status_code == 403 and r.json()["error"]["dlp"] == ["card"]
    assert falso.peticiones == []


def test_dlp_registra_y_deja_salir_lo_permitido(entorno, caplog) -> None:
    c, falso, _ = entorno
    caplog.set_level(logging.INFO)
    r = _post(c, _cuerpo(messages=[{"role": "user", "content": "NIF del emisor 12345678Z"}]))
    assert r.status_code == 200
    rec = [x for x in caplog.records if getattr(x, "event", "") == "salida_anthropic"][-1]
    assert rec.dlp == ["nif"] and "12345678Z" not in caplog.text


def test_herramientas_de_servidor_403(entorno) -> None:
    c, falso, _ = entorno
    r = _post(c, _cuerpo(tools=[{"type": "web_fetch_20260209", "name": "web_fetch"}]))
    assert r.status_code == 403 and falso.peticiones == []
    # una herramienta de cliente sí pasa
    r = _post(c, _cuerpo(tools=[{"name": "anotar", "description": "x",
                                 "input_schema": {"type": "object", "properties": {}}}]))
    assert r.status_code == 200


def test_sha256_de_imagenes_y_no_su_contenido(entorno, caplog) -> None:
    c, falso, _ = entorno
    caplog.set_level(logging.INFO)
    png = b"\x89PNG\r\n\x1a\n" + b"factura-escaneada" * 50
    b64 = base64.b64encode(png).decode()
    cuerpo = _cuerpo(messages=[{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
        {"type": "text", "text": "Extrae el total."}]}])
    assert _post(c, cuerpo).status_code == 200
    rec = [x for x in caplog.records if getattr(x, "event", "") == "salida_anthropic"][-1]
    assert rec.adjuntos == [{"tipo": "image", "media_type": "image/png",
                             "sha256": hashlib.sha256(png).hexdigest(), "bytes": len(png)}]
    assert b64[:40] not in caplog.text


def test_betas_no_permitidas_se_quitan(entorno) -> None:
    c, falso, _ = entorno
    _post(c, _cuerpo(), **{"anthropic-beta": "fast-mode-2026-02-01"})
    assert "anthropic-beta" not in falso.peticiones[0].headers


# ───────────────────────────────────────────── streaming
def test_streaming_reenvia_y_cobra(entorno) -> None:
    c, falso, _ = entorno
    with c.stream("POST", URL, json=_cuerpo(stream=True),
                  headers={"x-api-key": TOKEN_FM, "anthropic-version": "2023-06-01"}) as r:
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
        texto = "".join(r.iter_text())
    assert "message_stop" in texto and '"text":"hola"' in texto
    assert gw._state["salida"].libro.gastado("flux-medicion", "total") == pytest.approx(0.0002)
    assert gw._state["salida"].libro.reservado("flux-medicion", "total") == 0.0


def test_uso_sse_en_trozos_partidos() -> None:
    u = UsoSSE()
    s = (b'data: {"type":"message_start","message":{"usage":{"input_tokens":7,"output_tokens":1}}}\n\n'
         b'data: {"type":"message_delta","usage":{"output_tokens":9}}\n\ndata: {"type":"message_stop"}\n\n')
    for i in range(0, len(s), 5):
        u.alimentar(s[i:i + 5])
    assert u.completo and u.usage == {"input_tokens": 7, "output_tokens": 9}


# ───────────────────────────────────────────── el SDK oficial, con base_url al Gateway
def test_sdk_oficial_con_base_url(entorno) -> None:
    anthropic = pytest.importorskip("anthropic")
    c, falso, _ = entorno
    cli = anthropic.Anthropic(api_key=TOKEN_FM, base_url="http://testserver/salida/anthropic",
                              http_client=c, max_retries=0)
    msg = cli.messages.create(model=MODELO, max_tokens=64,
                              messages=[{"role": "user", "content": "hola"}])
    assert msg.content[0].text == "hola" and msg.usage.output_tokens == 200
    with pytest.raises(anthropic.PermissionDeniedError):
        cli.messages.create(model="claude-opus-5-5", max_tokens=64, messages=[{"role": "user", "content": "x"}])
