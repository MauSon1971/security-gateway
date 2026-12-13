"""0.6.0 · Salida controlada hacia la API de Anthropic (Bridge #1381 A).

`POST /salida/anthropic/v1/messages` recibe el MISMO cuerpo que la Messages API, de modo que el
SDK oficial sirve tal cual con `base_url="http://127.0.0.1:8850/salida/anthropic"` y, como
`api_key`, el token del consumidor en el Gateway (llega en `x-api-key`; también vale `X-SG-Token`
o `Authorization: Bearer`).

Por qué existe: la clave de Anthropic vive SÓLO aquí (entorno del servicio, `SG_ANTHROPIC_API_KEY`,
entregada con `rotate.sh`). Ningún consumidor la tiene, y todo lo que sale:
  1. viene de un consumidor IDENTIFICADO (anónimo → 401) que está en la lista blanca (→ 403) y pide
     un modelo que tiene permitido (→ 403);
  2. pasa por el DLP del Gateway (capa 4) — los tipos que la política del consumidor bloquea paran
     la salida (→ 403); el resto se registra —, sin herramientas que ejecute Anthropic salvo permiso;
  3. deja el sha256 de cada imagen o documento binario, nunca su contenido;
  4. cuenta su coste con `usage` y la tabla de precios de `config/salida.toml`, contra un tope en
     euros por consumidor (superado → 402 con el gasto acumulado). Una petición en vuelo reserva su
     coste máximo (max_tokens + estimación de entrada) para que dos a la vez no rompan el tope.
Registro por petición (log `salida_anthropic`): consumidor, modelo, tokens, coste, latencia y
veredicto. Sin contenido.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import math
import os
import tempfile
import threading
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from fastapi.responses import JSONResponse, Response, StreamingResponse
from prometheus_client import Counter

from .guards.dlp import scan_dlp

log = logging.getLogger("security_gateway.salida")

RUTA_CONFIG_DEFECTO = str(Path(__file__).resolve().parent.parent / "config" / "salida.toml")
RUTA_GASTO_DEFECTO = "/var/lib/security-gateway/salida_gasto.json"
ENV_CLAVE = "SG_ANTHROPIC_API_KEY"

_METRIC_SALIDA = Counter(
    "vkf_gateway_salida_total",
    "Peticiones de salida a Anthropic por consumidor y veredicto (0.6.0)",
    ["consumer", "veredicto"],
)
_METRIC_COSTE = Counter(
    "vkf_gateway_salida_coste_eur_total",
    "Coste acumulado de la salida a Anthropic, en euros (0.6.0)",
    ["consumer", "modelo"],
)

# Claves del cuerpo que no son contenido: no pasan por el DLP (un `signature` de thinking es
# base64 opaco y daría falsos IBAN/tarjeta).
_NO_CONTENIDO = frozenset({"model", "type", "role", "media_type", "signature", "id", "tool_use_id",
                           "cache_control", "stop_reason", "stop_sequence"})


# ─────────────────────────────────────────────── errores con forma de la Messages API
def error(status: int, tipo: str, mensaje: str, **extra: Any) -> JSONResponse:
    """Mismo sobre que Anthropic (`{"type":"error","error":{...}}`): el SDK lo entiende."""
    cuerpo: dict[str, Any] = {"type": "error", "error": {"type": tipo, "message": mensaje, **extra}}
    return JSONResponse(cuerpo, status_code=status)


class Rechazo(Exception):
    def __init__(self, status: int, tipo: str, mensaje: str, veredicto: str, **extra: Any) -> None:
        super().__init__(mensaje)
        self.status, self.tipo, self.mensaje, self.veredicto, self.extra = status, tipo, mensaje, veredicto, extra

    def respuesta(self) -> JSONResponse:
        return error(self.status, self.tipo, self.mensaje, **self.extra)


# ─────────────────────────────────────────────── configuración
@dataclass(frozen=True)
class Tramo:
    hasta: int          # 0 = sin límite
    entrada: float      # $/MTok
    salida: float


@dataclass(frozen=True)
class Precio:
    tramos: tuple[Tramo, ...]
    cache_escritura_x: float = 2.0
    cache_lectura_x: float = 0.1

    def tramo(self, tokens_prompt: int) -> Tramo:
        for t in self.tramos:
            if t.hasta == 0 or tokens_prompt <= t.hasta:
                return t
        return self.tramos[-1]


@dataclass(frozen=True)
class Politica:
    nombre: str
    modelos: frozenset[str]
    tope_eur: float
    periodo: str = "total"
    dlp_bloquear: frozenset[str] = frozenset({"card", "nif", "nie", "iban"})
    herramientas_servidor: bool = False
    betas: frozenset[str] = frozenset()
    max_tokens: int = 8192


@dataclass(frozen=True)
class Config:
    url: str
    version_api: str
    timeout_s: float
    max_cuerpo_bytes: int
    eur_por_usd: float
    precios: dict[str, Precio]
    consumidores: dict[str, Politica]


def leer_config(ruta: str) -> Config:
    with open(ruta, "rb") as fh:
        d = tomllib.load(fh)
    g = d.get("general", {})
    precios = {
        m: Precio(
            tramos=tuple(Tramo(int(t.get("hasta", 0)), float(t["entrada"]), float(t["salida"]))
                         for t in p["tramos"]),
            cache_escritura_x=float(p.get("cache_escritura_x", 2.0)),
            cache_lectura_x=float(p.get("cache_lectura_x", 0.1)),
        )
        for m, p in d.get("precios", {}).items()
    }
    cons = {}
    for n, c in d.get("consumidores", {}).items():
        periodo = str(c.get("periodo", "total"))
        if periodo not in ("total", "mes"):
            raise ValueError(f"consumidor {n}: periodo «{periodo}» no es total|mes")
        cons[n] = Politica(
            nombre=n,
            modelos=frozenset(c.get("modelos", [])),
            tope_eur=float(c["tope_eur"]),
            periodo=periodo,
            dlp_bloquear=frozenset(c.get("dlp_bloquear", ["card", "nif", "nie", "iban"])),
            herramientas_servidor=bool(c.get("herramientas_servidor", False)),
            betas=frozenset(c.get("betas", [])),
            max_tokens=int(c.get("max_tokens", 8192)),
        )
    return Config(
        url=str(g.get("url_anthropic", "https://api.anthropic.com")).rstrip("/"),
        version_api=str(g.get("version_api", "2023-06-01")),
        timeout_s=float(g.get("timeout_s", 600)),
        max_cuerpo_bytes=int(g.get("max_cuerpo_bytes", 32 * 1024 * 1024)),
        eur_por_usd=float(g.get("eur_por_usd", 1.0)),
        precios=precios,
        consumidores=cons,
    )


class FuenteConfig:
    """Relee el TOML cuando cambia su mtime. Si el fichero nuevo no se puede leer, se queda con
    el último bueno y lo dice en /health (no abre ni cierra nada por un error de edición)."""

    def __init__(self, ruta: str) -> None:
        self.ruta, self._mtime, self.error = ruta, None, None
        self._cfg: Config | None = None
        self.actual()

    def actual(self) -> Config | None:
        try:
            mt = os.stat(self.ruta).st_mtime
        except OSError as e:
            self.error = f"no_se_lee:{type(e).__name__}"
            return self._cfg
        if mt != self._mtime:
            try:
                self._cfg, self._mtime, self.error = leer_config(self.ruta), mt, None
            except Exception as e:  # noqa: BLE001
                self.error = f"config_invalida:{type(e).__name__}:{e}"
                log.error("salida_config_invalida", extra={"event": "salida_config_invalida",
                                                           "reason": self.error})
        return self._cfg


# ─────────────────────────────────────────────── coste
def coste_usd(precio: Precio, usage: dict[str, Any]) -> float:
    ent = int(usage.get("input_tokens") or 0)
    sal = int(usage.get("output_tokens") or 0)
    cw = int(usage.get("cache_creation_input_tokens") or 0)
    cr = int(usage.get("cache_read_input_tokens") or 0)
    t = precio.tramo(ent + cw + cr)
    return (ent * t.entrada + cw * t.entrada * precio.cache_escritura_x
            + cr * t.entrada * precio.cache_lectura_x + sal * t.salida) / 1_000_000


def coste_maximo_usd(precio: Precio, bytes_cuerpo: int, max_tokens: int) -> float:
    """Cota para reservar antes de salir: entrada estimada a 1 token cada 3 bytes del cuerpo (por
    exceso: el base64 de una imagen pesa mucho más que sus tokens) y la salida entera."""
    ent = math.ceil(bytes_cuerpo / 3)
    t = precio.tramo(ent)
    return (ent * t.entrada + max_tokens * t.salida) / 1_000_000


# ─────────────────────────────────────────────── libro de gasto (persistente)
def clave_periodo(periodo: str, ahora: datetime | None = None) -> str:
    if periodo == "mes":
        return (ahora or datetime.now(timezone.utc)).strftime("%Y-%m")
    return "total"


@dataclass
class LibroGasto:
    """Gasto acumulado por consumidor y periodo, en euros, en un JSON que sobrevive al reinicio
    (si viviera en memoria, reiniciar el servicio pondría el tope a cero). Escritura atómica.
    Si el fichero existe y no se entiende, NO se sale (fail-closed)."""
    ruta: str
    _datos: dict[str, dict[str, float]] = field(default_factory=dict)
    _reservas: dict[str, dict[str, float]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    error: str | None = None

    def __post_init__(self) -> None:
        try:
            with open(self.ruta, encoding="utf-8") as fh:
                d = json.load(fh)
            self._datos = {c: {p: float(v) for p, v in ps.items()} for c, ps in d.get("gasto", {}).items()}
        except FileNotFoundError:
            self._datos = {}
        except (OSError, ValueError, AttributeError) as e:
            self.error = f"libro_ilegible:{type(e).__name__}"
            log.error("salida_libro_ilegible", extra={"event": "salida_libro_ilegible", "reason": self.error})

    def gastado(self, consumidor: str, periodo: str) -> float:
        return self._datos.get(consumidor, {}).get(periodo, 0.0)

    def reservado(self, consumidor: str, periodo: str) -> float:
        return self._reservas.get(consumidor, {}).get(periodo, 0.0)

    def reservar(self, consumidor: str, periodo: str, eur: float, tope: float) -> tuple[bool, float]:
        """→ (cabe, gastado). Atómico respecto a otras peticiones."""
        with self._lock:
            g = self.gastado(consumidor, periodo)
            if self.error or g + self.reservado(consumidor, periodo) + eur > tope:
                return False, g
            r = self._reservas.setdefault(consumidor, {})
            r[periodo] = r.get(periodo, 0.0) + eur
            return True, g

    def cerrar(self, consumidor: str, periodo: str, reserva: float, real: float) -> float:
        """Suelta la reserva y apunta el gasto real. → gastado tras apuntar."""
        with self._lock:
            r = self._reservas.setdefault(consumidor, {})
            r[periodo] = max(0.0, r.get(periodo, 0.0) - reserva)
            if real > 0:
                c = self._datos.setdefault(consumidor, {})
                c[periodo] = c.get(periodo, 0.0) + real
                self._guardar()
            return self.gastado(consumidor, periodo)

    def _guardar(self) -> None:
        d = Path(self.ruta).parent
        try:
            d.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".salida_gasto.", dir=str(d))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"v": 1, "actualizado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                           "gasto": self._datos}, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.ruta)
        except OSError as e:
            # El gasto sigue contado en memoria; se avisa para que no pase inadvertido.
            log.error("salida_libro_no_se_escribe", extra={"event": "salida_libro_no_se_escribe",
                                                           "reason": type(e).__name__})

    def estado(self) -> dict[str, Any]:
        return {"ruta": self.ruta, "error": self.error,
                "gasto_eur": {c: {p: round(v, 6) for p, v in ps.items()} for c, ps in self._datos.items()}}


# ─────────────────────────────────────────────── inspección del cuerpo
@dataclass
class Inspeccion:
    textos: list[str] = field(default_factory=list)
    adjuntos: list[dict[str, Any]] = field(default_factory=list)   # {tipo, sha256, bytes|origen}
    herramientas_servidor: list[str] = field(default_factory=list)


def _hash_fuente(bloque_tipo: str, fuente: dict[str, Any], insp: Inspeccion) -> None:
    st = fuente.get("type")
    if st == "base64" and isinstance(fuente.get("data"), str):
        try:
            crudo = base64.b64decode(fuente["data"], validate=False)
        except (binascii.Error, ValueError):
            crudo = fuente["data"].encode("utf-8")
        insp.adjuntos.append({"tipo": bloque_tipo, "media_type": fuente.get("media_type"),
                              "sha256": hashlib.sha256(crudo).hexdigest(), "bytes": len(crudo)})
    elif st == "url" and isinstance(fuente.get("url"), str):
        insp.adjuntos.append({"tipo": bloque_tipo, "origen": "url",
                              "sha256": hashlib.sha256(fuente["url"].encode("utf-8")).hexdigest()})
        insp.textos.append(fuente["url"])
    elif st == "file" and isinstance(fuente.get("file_id"), str):
        insp.adjuntos.append({"tipo": bloque_tipo, "origen": "file_id",
                              "sha256": hashlib.sha256(fuente["file_id"].encode("utf-8")).hexdigest()})
    elif st == "text" and isinstance(fuente.get("data"), str):
        insp.textos.append(fuente["data"])
    else:
        _recorrer(fuente, insp)


def _recorrer(nodo: Any, insp: Inspeccion) -> None:
    if isinstance(nodo, str):
        insp.textos.append(nodo)
    elif isinstance(nodo, list):
        for x in nodo:
            _recorrer(x, insp)
    elif isinstance(nodo, dict):
        tipo = nodo.get("type")
        if tipo == "redacted_thinking":
            return
        if isinstance(nodo.get("source"), dict) and tipo in ("image", "document", "file", "container_upload"):
            _hash_fuente(str(tipo), nodo["source"], insp)
            for k, v in nodo.items():
                if k not in ("source", *_NO_CONTENIDO):
                    _recorrer(v, insp)
            return
        for k, v in nodo.items():
            if k not in _NO_CONTENIDO:
                _recorrer(v, insp)


def inspeccionar(cuerpo: dict[str, Any]) -> Inspeccion:
    insp = Inspeccion()
    for k in ("system", "messages", "tools", "tool_choice", "metadata"):
        if k in cuerpo:
            _recorrer(cuerpo[k], insp)
    for t in cuerpo.get("tools") or []:
        # Herramienta de cliente: sin `type` o `custom`. Cualquier otro tipo lo define Anthropic
        # (web_search, web_fetch, code_execution, bash…): sale del perímetro del Gateway.
        if isinstance(t, dict) and t.get("type") not in (None, "custom"):
            insp.herramientas_servidor.append(str(t.get("type")))
    for k in ("mcp_servers", "container"):
        if cuerpo.get(k):
            insp.herramientas_servidor.append(k)
    return insp


# ─────────────────────────────────────────────── uso en streaming
class UsoSSE:
    """Lee los eventos SSE al vuelo SIN alterarlos y se queda con `usage`: message_start trae la
    entrada (y la caché); message_delta, la salida acumulada."""

    def __init__(self) -> None:
        self._buf = b""
        self.usage: dict[str, int] = {}
        self.completo = False

    def alimentar(self, trozo: bytes) -> None:
        self._buf += trozo
        while b"\n" in self._buf:
            linea, self._buf = self._buf.split(b"\n", 1)
            linea = linea.strip()
            if not linea.startswith(b"data:"):
                continue
            try:
                ev = json.loads(linea[5:].strip())
            except ValueError:
                continue
            t = ev.get("type")
            u = None
            if t == "message_start":
                u = (ev.get("message") or {}).get("usage")
            elif t == "message_delta":
                u = ev.get("usage")
            elif t == "message_stop":
                self.completo = True
            if isinstance(u, dict):
                for k, v in u.items():
                    if isinstance(v, int) and v >= self.usage.get(k, 0):
                        self.usage[k] = v


# ─────────────────────────────────────────────── salida
@dataclass
class Peticion:
    consumidor: str
    modelo: str = "?"
    stream: bool = False
    periodo: str = "total"
    reserva_eur: float = 0.0
    inicio: float = field(default_factory=time.monotonic)
    id: str = field(default_factory=lambda: f"sal-{uuid.uuid4().hex[:16]}")
    adjuntos: list[dict[str, Any]] = field(default_factory=list)
    dlp: list[str] = field(default_factory=list)


class Salida:
    def __init__(self, ruta_config: str | None = None, ruta_gasto: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.config = FuenteConfig(ruta_config or os.getenv("SG_SALIDA_CONFIG") or RUTA_CONFIG_DEFECTO)
        self.libro = LibroGasto(ruta_gasto or os.getenv("SG_SALIDA_GASTO_PATH") or RUTA_GASTO_DEFECTO)
        self._transport = transport
        self._cliente: httpx.AsyncClient | None = None

    @staticmethod
    def clave() -> str | None:
        # Se lee del entorno en cada petición y nunca se guarda en un objeto que se pueda volcar.
        v = os.environ.get(ENV_CLAVE, "").strip()
        return v or None

    def _http(self, cfg: Config) -> httpx.AsyncClient:
        if self._cliente is None:
            self._cliente = httpx.AsyncClient(transport=self._transport,
                                              timeout=httpx.Timeout(cfg.timeout_s, connect=10.0))
        return self._cliente

    async def cerrar(self) -> None:
        if self._cliente is not None:
            await self._cliente.aclose()

    def estado(self) -> dict[str, Any]:
        cfg = self.config.actual()
        return {
            "clave_cargada": self.clave() is not None,     # sí/no; nunca el valor
            "config": self.config.ruta,
            "config_error": self.config.error,
            "consumidores": {
                n: {"modelos": sorted(p.modelos), "tope_eur": p.tope_eur, "periodo": p.periodo,
                    "gastado_eur": round(self.libro.gastado(n, clave_periodo(p.periodo)), 6)}
                for n, p in (cfg.consumidores.items() if cfg else [])
            },
            "libro": {"ruta": self.libro.ruta, "error": self.libro.error},
        }

    # ── registro ────────────────────────────────────────────────────────────────────
    def _registrar(self, p: Peticion, veredicto: str, usage: dict[str, Any] | None = None,
                   coste_eur: float = 0.0, gastado: float | None = None, status: int = 0) -> None:
        _METRIC_SALIDA.labels(consumer=p.consumidor, veredicto=veredicto).inc()
        if coste_eur > 0:
            _METRIC_COSTE.labels(consumer=p.consumidor, modelo=p.modelo).inc(coste_eur)
        u = usage or {}
        log.info("salida_anthropic", extra={
            "event": "salida_anthropic",
            "source_id": p.id,
            "consumer": p.consumidor,
            "modelo": p.modelo,
            "stream": p.stream,
            "status": status,
            "veredicto": veredicto,
            "tokens": {k: int(u.get(k) or 0) for k in ("input_tokens", "output_tokens",
                                                       "cache_creation_input_tokens", "cache_read_input_tokens")},
            "coste_eur": round(coste_eur, 8),
            "gasto_eur": None if gastado is None else round(gastado, 6),
            "latency_ms": int((time.monotonic() - p.inicio) * 1000),
            "adjuntos": p.adjuntos,      # sha256 y tamaño, nunca el contenido
            "dlp": p.dlp,                # tipos detectados, nunca el dato
        })

    def _cabeceras(self, p: Peticion, pol: Politica, gastado: float) -> dict[str, str]:
        return {"X-SG-Salida-Id": p.id, "X-SG-Gasto-EUR": f"{gastado:.6f}",
                "X-SG-Tope-EUR": f"{pol.tope_eur:.2f}", "X-SG-Consumer": p.consumidor}

    # ── entrada ─────────────────────────────────────────────────────────────────────
    async def enviar(self, consumidor: str, crudo: bytes, cabeceras_in: dict[str, str]) -> Response:
        p = Peticion(consumidor=consumidor)
        try:
            return await self._enviar(p, crudo, cabeceras_in)
        except Rechazo as r:
            self._registrar(p, r.veredicto, status=r.status)
            return r.respuesta()

    async def _enviar(self, p: Peticion, crudo: bytes, cabeceras_in: dict[str, str]) -> Response:
        cfg = self.config.actual()
        if cfg is None:
            raise Rechazo(503, "api_error", "salida no configurada: falta o no se lee "
                          f"{self.config.ruta} ({self.config.error})", "sin_config")
        pol = cfg.consumidores.get(p.consumidor)
        if pol is None:
            raise Rechazo(403, "permission_error",
                          f"el consumidor «{p.consumidor}» no está autorizado a salir a Anthropic", "consumidor_no_autorizado")
        if self.libro.error:
            raise Rechazo(503, "api_error", f"libro de gasto ilegible ({self.libro.ruta}): sin él no se "
                          "puede garantizar el tope; no sale nada hasta repararlo", "libro_ilegible")
        clave = self.clave()
        if clave is None:
            raise Rechazo(503, "api_error", f"el Gateway no tiene la clave de Anthropic ({ENV_CLAVE}). "
                          "La carga el SAdmin con rotate.sh en /etc/security-gateway/.env y se reinicia "
                          "security-gateway", "sin_clave")
        if len(crudo) > cfg.max_cuerpo_bytes:
            raise Rechazo(413, "request_too_large", f"cuerpo de {len(crudo)} bytes > {cfg.max_cuerpo_bytes}", "cuerpo_grande")
        try:
            cuerpo = json.loads(crudo)
            assert isinstance(cuerpo, dict)
        except (ValueError, AssertionError):
            raise Rechazo(400, "invalid_request_error", "el cuerpo no es un objeto JSON", "json_invalido") from None

        p.modelo = str(cuerpo.get("model") or "?")
        p.stream = bool(cuerpo.get("stream"))
        p.periodo = clave_periodo(pol.periodo)
        if p.modelo not in pol.modelos:
            raise Rechazo(403, "permission_error", f"modelo «{p.modelo}» fuera de la lista blanca de "
                          f"«{p.consumidor}»: {sorted(pol.modelos)}", "modelo_no_permitido")
        precio = cfg.precios.get(p.modelo)
        if precio is None:
            raise Rechazo(403, "permission_error", f"modelo «{p.modelo}» sin precio en la config: "
                          "sin precio no hay tope que valga", "modelo_sin_precio")
        mt = cuerpo.get("max_tokens")
        if not isinstance(mt, int) or mt < 0 or mt > pol.max_tokens:
            raise Rechazo(400, "invalid_request_error",
                          f"max_tokens debe ser un entero entre 0 y {pol.max_tokens} para «{p.consumidor}»", "max_tokens")

        # ── controles de lo saliente ──
        insp = inspeccionar(cuerpo)
        p.adjuntos = insp.adjuntos
        if insp.herramientas_servidor and not pol.herramientas_servidor:
            raise Rechazo(403, "permission_error", "herramientas que ejecuta Anthropic no permitidas para "
                          f"«{p.consumidor}»: {sorted(set(insp.herramientas_servidor))}", "herramientas_servidor")
        _riesgo, hits = scan_dlp("\n".join(insp.textos))
        p.dlp = sorted({h["kind"] for h in hits})
        bloquean = sorted(set(p.dlp) & pol.dlp_bloquear)
        if bloquean:
            raise Rechazo(403, "permission_error", f"DLP: el contenido lleva {bloquean}, que la política "
                          f"de «{p.consumidor}» no deja salir", "dlp_bloqueado", dlp=bloquean)

        # ── tope de gasto: reserva del coste máximo ──
        p.reserva_eur = coste_maximo_usd(precio, len(crudo), mt) * cfg.eur_por_usd
        cabe, gastado = self.libro.reservar(p.consumidor, p.periodo, p.reserva_eur, pol.tope_eur)
        if not cabe:
            superado = gastado >= pol.tope_eur
            raise Rechazo(402, "tope_gasto_superado",
                          (f"tope de gasto superado: «{p.consumidor}» lleva {gastado:.4f} € de {pol.tope_eur:.2f} €"
                           if superado else
                           f"esta petición podría costar hasta {p.reserva_eur:.4f} € y «{p.consumidor}» lleva "
                           f"{gastado:.4f} € de {pol.tope_eur:.2f} € (más lo que hay en vuelo)"),
                          "tope_superado" if superado else "tope_no_cabe",
                          gastado_eur=round(gastado, 6), tope_eur=pol.tope_eur, periodo=p.periodo)

        # ── salir ──
        cab = {"x-api-key": clave, "content-type": "application/json",
               "anthropic-version": cabeceras_in.get("anthropic-version") or cfg.version_api}
        betas = [b.strip() for b in (cabeceras_in.get("anthropic-beta") or "").split(",") if b.strip()]
        betas_ok = [b for b in betas if b in pol.betas]
        if betas_ok:
            cab["anthropic-beta"] = ",".join(betas_ok)
        url = f"{cfg.url}/v1/messages"
        http = self._http(cfg)
        try:
            req = http.build_request("POST", url, content=crudo, headers=cab)
            resp = await http.send(req, stream=p.stream)
        except httpx.HTTPError as e:
            self.libro.cerrar(p.consumidor, p.periodo, p.reserva_eur, 0.0)
            raise Rechazo(502, "api_error", f"no se pudo hablar con Anthropic: {type(e).__name__}",
                          "error_red") from None
        finally:
            del cab, clave

        if resp.status_code != 200:
            contenido = await resp.aread() if p.stream else resp.content
            await resp.aclose()
            g = self.libro.cerrar(p.consumidor, p.periodo, p.reserva_eur, 0.0)
            self._registrar(p, f"anthropic_{resp.status_code}", gastado=g, status=resp.status_code)
            h = self._cabeceras(p, pol, g)
            for k in ("request-id", "retry-after"):
                if k in resp.headers:
                    h[k] = resp.headers[k]
            return Response(contenido, status_code=resp.status_code, headers=h,
                            media_type=resp.headers.get("content-type", "application/json"))

        if not p.stream:
            try:
                usage = (resp.json() or {}).get("usage") or {}
            except ValueError:
                usage = {}
            real = coste_usd(precio, usage) * cfg.eur_por_usd if usage else p.reserva_eur
            g = self.libro.cerrar(p.consumidor, p.periodo, p.reserva_eur, real)
            self._registrar(p, "ok" if usage else "ok_sin_usage", usage, real, g, 200)
            h = self._cabeceras(p, pol, g)
            h["X-SG-Coste-EUR"] = f"{real:.8f}"
            if "request-id" in resp.headers:
                h["request-id"] = resp.headers["request-id"]
            return Response(resp.content, status_code=200, headers=h, media_type="application/json")

        # streaming: se reenvía cada trozo tal cual y se cuenta al cerrar
        uso = UsoSSE()
        gastado_antes = self.libro.gastado(p.consumidor, p.periodo)

        async def flujo() -> AsyncIterator[bytes]:
            try:
                async for trozo in resp.aiter_bytes():
                    uso.alimentar(trozo)
                    yield trozo
            finally:
                await resp.aclose()
                if uso.completo and uso.usage:
                    real, ver = coste_usd(precio, uso.usage) * cfg.eur_por_usd, "ok"
                else:
                    # Cortado a medias: Anthropic cobra lo generado y aquí no se ha visto entero.
                    # Se apunta la cota (la reserva), lado seguro del tope.
                    real = max(p.reserva_eur, coste_usd(precio, uso.usage) * cfg.eur_por_usd)
                    ver = "stream_incompleto"
                g = self.libro.cerrar(p.consumidor, p.periodo, p.reserva_eur, real)
                self._registrar(p, ver, uso.usage, real, g, 200)

        h = self._cabeceras(p, pol, gastado_antes)
        if "request-id" in resp.headers:
            h["request-id"] = resp.headers["request-id"]
        return StreamingResponse(flujo(), status_code=200, headers=h, media_type="text/event-stream")
