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

0.6.1 (Bridge «lectura-con-ia-configurador-261213» A):
  - consumidor `flux-lectura` con contabilidad y tope MENSUAL POR EMPRESA (cabecera `X-SG-Empresa`);
  - `GET /salida/gasto?mes=AAAA-MM`, sólo lectura, para consumidores LECTORES (`projects-gasto`);
  - la reserva previa se estima con los tokens visuales reales (⌈ancho/28⌉ × ⌈alto/28⌉, con tope)
    y no con el tamaño en bytes (0.6.0 reservaba 2,51 € para una petición de menos de un céntimo);
  - el libro guarda DÓLARES (la moneda en que cobra Anthropic) y el tope se convierte con `eur_por_usd`;
  - DLP de secretos (`scan_secretos`): claves y credenciales no salen nunca, se pidan o no;
  - tope superado → 429 con `x-should-retry: false` (el SDK no reintenta).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import math
import os
import re
import struct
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

from .guards.dlp import scan_dlp, scan_secretos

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
        return error(self.status, self.tipo, self.mensaje,
                     **{k: v for k, v in self.extra.items() if not k.startswith("_")})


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
    tope_eur: float | None = None            # tope del consumidor (None = sin tope propio)
    periodo: str = "total"
    dlp_bloquear: frozenset[str] = frozenset({"card", "nif", "nie", "iban", "secreto"})
    herramientas_servidor: bool = False
    betas: frozenset[str] = frozenset()
    max_tokens: int = 8192
    max_cuerpo_bytes: int | None = None      # None = el general
    # 0.6.1 · contabilidad por empresa: si hay empresas, la cabecera es obligatoria y cada una
    # tiene su tope MENSUAL en dólares (la moneda en que cobra Anthropic).
    empresas: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class Estimacion:
    """Cómo se acota el coste ANTES de salir (0.6.1). Ver `estimar_tokens_entrada`."""
    px_por_token: int = 28                   # token visual = celda de 28 × 28 px
    max_lado_px: int = 2576                  # Anthropic reduce la imagen si el lado largo pasa de aquí
    max_tokens_imagen: int = 4784            # techo de tokens visuales por imagen
    tokens_por_pagina_pdf: int = 6500        # imagen de página al techo + texto de la página
    caracteres_por_token: float = 3.0        # texto: por exceso (en español ~4)
    tokens_fijos: int = 200                  # sobre de la petición


@dataclass(frozen=True)
class Config:
    url: str
    version_api: str
    timeout_s: float
    max_cuerpo_bytes: int
    eur_por_usd: float
    precios: dict[str, Precio]
    consumidores: dict[str, Politica]
    lectores: dict[str, frozenset[str]] = field(default_factory=dict)   # lector → consumidores que ve
    estimacion: Estimacion = field(default_factory=Estimacion)
    cabecera_empresa: str = "x-sg-empresa"


DLP_TIPOS = frozenset({"card", "nif", "nie", "iban", "email_third_party", "phone", "secreto"})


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
        dlp = frozenset(c.get("dlp_bloquear", ["card", "nif", "nie", "iban", "secreto"]))
        if dlp - DLP_TIPOS:
            raise ValueError(f"consumidor {n}: dlp_bloquear desconocido {sorted(dlp - DLP_TIPOS)}")
        emp_def = c.get("tope_usd_mes_por_empresa")
        empresas = {str(e).upper(): float(emp_def) for e in c.get("empresas", [])} if emp_def is not None else {}
        for e, t in (c.get("topes_usd_mes") or {}).items():       # excepciones por empresa
            empresas[str(e).upper()] = float(t)
        if c.get("empresas") and emp_def is None and not c.get("topes_usd_mes"):
            raise ValueError(f"consumidor {n}: empresas sin tope_usd_mes_por_empresa")
        if c.get("tope_eur") is None and not empresas:
            raise ValueError(f"consumidor {n}: sin tope_eur ni topes por empresa (sin tope no sale)")
        cons[n] = Politica(
            nombre=n,
            modelos=frozenset(c.get("modelos", [])),
            tope_eur=None if c.get("tope_eur") is None else float(c["tope_eur"]),
            periodo=periodo,
            dlp_bloquear=dlp,
            herramientas_servidor=bool(c.get("herramientas_servidor", False)),
            betas=frozenset(c.get("betas", [])),
            max_tokens=int(c.get("max_tokens", 8192)),
            max_cuerpo_bytes=None if c.get("max_cuerpo_bytes") is None else int(c["max_cuerpo_bytes"]),
            empresas=empresas,
        )
    lectores = {n: frozenset(v.get("consumidores", [])) for n, v in d.get("lectores", {}).items()}
    choque = set(lectores) & set(cons)
    if choque:
        raise ValueError(f"{sorted(choque)} no pueden ser a la vez lectores y consumidores de salida")
    e = d.get("estimacion", {})
    return Config(
        url=str(g.get("url_anthropic", "https://api.anthropic.com")).rstrip("/"),
        version_api=str(g.get("version_api", "2023-06-01")),
        timeout_s=float(g.get("timeout_s", 600)),
        max_cuerpo_bytes=int(g.get("max_cuerpo_bytes", 32 * 1024 * 1024)),
        eur_por_usd=float(g.get("eur_por_usd", 1.0)),
        precios=precios,
        consumidores=cons,
        lectores=lectores,
        estimacion=Estimacion(**{k: type(getattr(Estimacion, k))(v) for k, v in e.items()
                                 if k in Estimacion.__dataclass_fields__}),
        cabecera_empresa=str(g.get("cabecera_empresa", "X-SG-Empresa")).lower(),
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
            mt = os.stat(self.ruta).st_mtime_ns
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


def tokens_imagen(ancho: int, alto: int, est: Estimacion) -> int:
    """⌈ancho/28⌉ × ⌈alto/28⌉ tras la reducción que hace Anthropic al lado largo, con techo."""
    if ancho <= 0 or alto <= 0:
        return est.max_tokens_imagen
    f = min(1.0, est.max_lado_px / max(ancho, alto))
    a, h = max(1, round(ancho * f)), max(1, round(alto * f))
    return min(est.max_tokens_imagen, math.ceil(a / est.px_por_token) * math.ceil(h / est.px_por_token))


def estimar_tokens_entrada(insp: "Inspeccion", est: Estimacion) -> int:
    """Cota de los tokens de entrada SIN contar bytes de base64 (0.6.0 lo hacía y una imagen de
    1 MB «pesaba» 330.000 tokens). Texto por caracteres; imágenes por sus píxeles; PDF por páginas.
    Lo que no se puede medir (imagen ilegible, url, file_id) cuenta al techo."""
    n = est.tokens_fijos + math.ceil(sum(len(t) for t in insp.textos) / est.caracteres_por_token)
    for a in insp.adjuntos:
        if a["tipo"] == "image":
            n += tokens_imagen(a.get("ancho", 0), a.get("alto", 0), est)
        elif "paginas" in a:
            n += a["paginas"] * est.tokens_por_pagina_pdf
        elif a.get("origen") in ("url", "file_id") or a["tipo"] == "document":
            # sin páginas conocidas: 100 páginas al techo (lado seguro)
            n += 100 * est.tokens_por_pagina_pdf
        else:
            n += est.max_tokens_imagen
    return n


def coste_maximo_usd(precio: Precio, tokens_entrada: int, max_tokens: int) -> float:
    t = precio.tramo(tokens_entrada)
    return (tokens_entrada * t.entrada + max_tokens * t.salida) / 1_000_000


# ─────────────────────────────────────────────── dimensiones sin librerías
def dimensiones_imagen(b: bytes) -> tuple[int, int] | None:
    """(ancho, alto) de PNG, JPEG, GIF o WebP leyendo la cabecera. None si no se reconoce."""
    try:
        if b[:8] == b"\x89PNG\r\n\x1a\n" and b[12:16] == b"IHDR":
            return struct.unpack(">II", b[16:24])
        if b[:6] in (b"GIF87a", b"GIF89a"):
            return struct.unpack("<HH", b[6:10])
        if b[:4] == b"RIFF" and b[8:12] == b"WEBP":
            ch = b[12:16]
            if ch == b"VP8 ":
                w, h = struct.unpack("<HH", b[26:30])
                return w & 0x3FFF, h & 0x3FFF
            if ch == b"VP8L":
                v = int.from_bytes(b[21:25], "little")
                return (v & 0x3FFF) + 1, ((v >> 14) & 0x3FFF) + 1
            if ch == b"VP8X":
                return int.from_bytes(b[24:27], "little") + 1, int.from_bytes(b[27:30], "little") + 1
        if b[:2] == b"\xff\xd8":
            i = 2
            while i + 9 < len(b):
                if b[i] != 0xFF:
                    i += 1
                    continue
                m = b[i + 1]
                if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7 or m == 0xFF:
                    i += 1 if m == 0xFF else 2
                    continue
                largo = struct.unpack(">H", b[i + 2:i + 4])[0]
                if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
                    h, w = struct.unpack(">HH", b[i + 5:i + 9])
                    return w, h
                i += 2 + largo
    except (struct.error, IndexError):
        return None
    return None


_PDF_PAGINA = re.compile(rb"/Type\s*/Page(?![s\w])")
_PDF_COUNT = re.compile(rb"/Type\s*/Pages\b[^>]*?/Count\s+(\d+)|/Count\s+(\d+)[^>]*?/Type\s*/Pages\b", re.S)


def paginas_pdf(b: bytes) -> int | None:
    """Páginas del PDF: el mayor /Count de los nodos /Pages, o los objetos /Page. None si no hay."""
    cuentas = [int(x or y) for x, y in _PDF_COUNT.findall(b)]
    n = max(cuentas) if cuentas else len(_PDF_PAGINA.findall(b))
    return n or None


# ─────────────────────────────────────────────── libro de gasto (persistente, en dólares)
def clave_periodo(periodo: str, ahora: datetime | None = None) -> str:
    if periodo == "mes":
        return (ahora or datetime.now(timezone.utc)).strftime("%Y-%m")
    return "total"


def sujeto_empresa(consumidor: str, empresa: str) -> str:
    return f"{consumidor}@{empresa}"


@dataclass
class LibroGasto:
    """Gasto en DÓLARES y número de llamadas por sujeto (consumidor, o `consumidor@EMPRESA`) y
    periodo, en un JSON que sobrevive al reinicio. Escritura atómica. Ilegible → no sale nada."""
    ruta: str
    _datos: dict[str, dict[str, dict[str, float]]] = field(default_factory=dict)
    _reservas: dict[tuple[str, str], float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    error: str | None = None

    def __post_init__(self) -> None:
        try:
            with open(self.ruta, encoding="utf-8") as fh:
                d = json.load(fh)
            if d.get("v") == 1:
                # Libro de 0.6.0: euros a eur_por_usd = 1,0 (fijo en 0.6.0) → el número ES el dólar.
                # No guardaba llamadas. Se migra al primer apunte (se escribe ya en v2).
                self._datos = {s: {p: {"usd": float(x), "n": 0} for p, x in ps.items()}
                               for s, ps in d["gasto"].items()}
                log.warning("salida_libro_v1_migrado", extra={"event": "salida_libro_v1_migrado"})
            elif d.get("v") == 2:
                self._datos = {s: {p: {"usd": float(x["usd"]), "n": int(x["n"])} for p, x in ps.items()}
                               for s, ps in d["gasto"].items()}
            else:
                raise ValueError(f"versión {d.get('v')!r}")
        except FileNotFoundError:
            self._datos = {}
        except (OSError, ValueError, AttributeError, KeyError, TypeError) as e:
            self.error = f"libro_ilegible:{type(e).__name__}"
            log.error("salida_libro_ilegible", extra={"event": "salida_libro_ilegible", "reason": self.error})

    def gastado(self, sujeto: str, periodo: str) -> float:
        return self._datos.get(sujeto, {}).get(periodo, {}).get("usd", 0.0)

    def llamadas(self, sujeto: str, periodo: str) -> int:
        return int(self._datos.get(sujeto, {}).get(periodo, {}).get("n", 0))

    def reservado(self, sujeto: str, periodo: str) -> float:
        return self._reservas.get((sujeto, periodo), 0.0)

    def reservar(self, cuentas: list[tuple[str, str, float]], usd: float) -> tuple[str, str, float, float] | None:
        """Reserva `usd` en TODAS las cuentas (sujeto, periodo, tope_usd) o en ninguna.
        → None si cabe; si no, la primera que no cabe: (sujeto, periodo, gastado, tope)."""
        with self._lock:
            for s, p, tope in cuentas:
                g = self.gastado(s, p)
                if self.error or g + self.reservado(s, p) + usd > tope:
                    return s, p, g, tope
            for s, p, _ in cuentas:
                self._reservas[(s, p)] = self._reservas.get((s, p), 0.0) + usd
            return None

    def cerrar(self, cuentas: list[tuple[str, str, float]], reserva: float, real: float, llamada: bool) -> None:
        """Suelta la reserva y apunta el gasto real (y la llamada) en todas las cuentas."""
        with self._lock:
            for s, p, _ in cuentas:
                self._reservas[(s, p)] = max(0.0, self._reservas.get((s, p), 0.0) - reserva)
                if real > 0 or llamada:
                    x = self._datos.setdefault(s, {}).setdefault(p, {"usd": 0.0, "n": 0})
                    x["usd"] += real
                    x["n"] += 1 if llamada else 0
            if real > 0 or llamada:
                self._guardar()

    def _guardar(self) -> None:
        d = Path(self.ruta).parent
        try:
            d.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=".salida_gasto.", dir=str(d))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"v": 2, "moneda": "USD",
                           "actualizado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                           "gasto": self._datos}, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.ruta)
        except OSError as e:
            log.error("salida_libro_no_se_escribe", extra={"event": "salida_libro_no_se_escribe",
                                                           "reason": type(e).__name__})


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
        adj: dict[str, Any] = {"tipo": bloque_tipo, "media_type": fuente.get("media_type"),
                               "sha256": hashlib.sha256(crudo).hexdigest(), "bytes": len(crudo)}
        # Metadatos para estimar el coste (no contenido): dimensiones de la imagen, páginas del PDF.
        if bloque_tipo == "image":
            dim = dimensiones_imagen(crudo)
            if dim:
                adj["ancho"], adj["alto"] = dim
        elif fuente.get("media_type") == "application/pdf" or crudo[:5] == b"%PDF-":
            pag = paginas_pdf(crudo)
            if pag:
                adj["paginas"] = pag
        insp.adjuntos.append(adj)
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
    empresa: str | None = None
    cuentas: list[tuple[str, str, float]] = field(default_factory=list)   # (sujeto, periodo, tope_usd)
    reserva_usd: float = 0.0
    tokens_estimados: int = 0
    inicio: float = field(default_factory=time.monotonic)
    id: str = field(default_factory=lambda: f"sal-{uuid.uuid4().hex[:16]}")
    adjuntos: list[dict[str, Any]] = field(default_factory=list)
    dlp: list[str] = field(default_factory=list)


_EMPRESA_OK = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,15}$")


def _segundos_a_fin_de_mes(ahora: datetime | None = None) -> int:
    a = ahora or datetime.now(timezone.utc)
    sig = datetime(a.year + (a.month == 12), a.month % 12 + 1, 1, tzinfo=timezone.utc)
    return max(1, int((sig - a).total_seconds()))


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
        out: dict[str, Any] = {
            "clave_cargada": self.clave() is not None,     # sí/no; nunca el valor
            "config": self.config.ruta,
            "config_error": self.config.error,
            "consumidores": {},
            "lectores": sorted(cfg.lectores) if cfg else [],
            "libro": {"ruta": self.libro.ruta, "error": self.libro.error},
        }
        for n, p in (cfg.consumidores.items() if cfg else []):
            c: dict[str, Any] = {"modelos": sorted(p.modelos), "periodo": p.periodo}
            if p.tope_eur is not None:
                c.update(tope_eur=p.tope_eur, gastado_usd=round(self.libro.gastado(n, clave_periodo(p.periodo)), 6))
            if p.empresas:
                c["empresas"] = sorted(p.empresas)
            out["consumidores"][n] = c
        return out

    # ── gasto por empresa (sólo lectura) ─────────────────────────────────────────────
    def gasto(self, lector: str, mes: str | None) -> JSONResponse:
        cfg = self.config.actual()
        if cfg is None:
            return error(503, "api_error", f"salida no configurada ({self.config.error})")
        if lector not in cfg.lectores:
            return error(403, "permission_error", f"«{lector}» no es lector del gasto de salida")
        mes = mes or clave_periodo("mes")
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", mes):
            return error(400, "invalid_request_error", "mes debe ser AAAA-MM")
        if self.libro.error:
            return error(503, "api_error", f"libro de gasto ilegible ({self.libro.ruta})")
        por_empresa: dict[str, dict[str, Any]] = {}
        for cons in sorted(cfg.lectores[lector]):
            pol = cfg.consumidores.get(cons)
            if pol is None:
                continue
            for emp, tope_usd in sorted(pol.empresas.items()):
                s = sujeto_empresa(cons, emp)
                e = por_empresa.setdefault(emp, {"gasto_usd": 0.0, "llamadas": 0, "tope_usd": 0.0})
                e["gasto_usd"] += self.libro.gastado(s, mes)
                e["llamadas"] += self.libro.llamadas(s, mes)
                e["tope_usd"] += tope_usd
        k = cfg.eur_por_usd
        return JSONResponse({
            "mes": mes,
            "moneda": "EUR",
            "por_empresa": {
                emp: {"gasto": round(e["gasto_usd"] * k, 6), "llamadas": e["llamadas"],
                      "tope": round(e["tope_usd"] * k, 2),
                      "gasto_usd": round(e["gasto_usd"], 6), "tope_usd": e["tope_usd"]}
                for emp, e in por_empresa.items()
            },
            "eur_por_usd": k,
        })

    # ── registro ────────────────────────────────────────────────────────────────────
    def _registrar(self, p: Peticion, veredicto: str, usage: dict[str, Any] | None = None,
                   coste_usd_: float = 0.0, eur_por_usd: float = 1.0, status: int = 0) -> None:
        _METRIC_SALIDA.labels(consumer=p.consumidor, veredicto=veredicto).inc()
        if coste_usd_ > 0:
            _METRIC_COSTE.labels(consumer=p.consumidor, modelo=p.modelo).inc(coste_usd_ * eur_por_usd)
        u = usage or {}
        log.info("salida_anthropic", extra={
            "event": "salida_anthropic",
            "source_id": p.id,
            "consumer": p.consumidor,
            "empresa": p.empresa,
            "modelo": p.modelo,
            "stream": p.stream,
            "status": status,
            "veredicto": veredicto,
            "tokens": {k: int(u.get(k) or 0) for k in ("input_tokens", "output_tokens",
                                                       "cache_creation_input_tokens", "cache_read_input_tokens")},
            "tokens_estimados": p.tokens_estimados,
            "coste_usd": round(coste_usd_, 8),
            "coste_eur": round(coste_usd_ * eur_por_usd, 8),
            "gasto_eur": {s: round(self.libro.gastado(s, per) * eur_por_usd, 6) for s, per, _ in p.cuentas},
            "latency_ms": int((time.monotonic() - p.inicio) * 1000),
            "adjuntos": p.adjuntos,      # sha256, tamaño y dimensiones; nunca el contenido
            "dlp": p.dlp,                # tipos detectados, nunca el dato
        })

    def _cabeceras(self, p: Peticion, k: float) -> dict[str, str]:
        h = {"X-SG-Salida-Id": p.id, "X-SG-Consumer": p.consumidor}
        if p.cuentas:
            s, per, tope = p.cuentas[-1]       # la más estrecha: la de la empresa si la hay
            h["X-SG-Gasto-EUR"] = f"{self.libro.gastado(s, per) * k:.6f}"
            h["X-SG-Tope-EUR"] = f"{tope * k:.2f}"
        if p.empresa:
            h["X-SG-Empresa"] = p.empresa
        return h

    # ── entrada ─────────────────────────────────────────────────────────────────────
    async def enviar(self, consumidor: str, crudo: bytes, cabeceras_in: dict[str, str]) -> Response:
        p = Peticion(consumidor=consumidor)
        try:
            return await self._enviar(p, crudo, cabeceras_in)
        except Rechazo as r:
            self._registrar(p, r.veredicto, status=r.status)
            resp = r.respuesta()
            for k, v in r.extra.get("_cabeceras", {}).items():
                resp.headers[k] = v
            return resp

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
        max_cuerpo = min(pol.max_cuerpo_bytes or cfg.max_cuerpo_bytes, cfg.max_cuerpo_bytes)
        if len(crudo) > max_cuerpo:
            raise Rechazo(413, "request_too_large", f"cuerpo de {len(crudo)} bytes > {max_cuerpo}", "cuerpo_grande")

        # ── empresa (0.6.1) ──
        if pol.empresas:
            emp = (cabeceras_in.get(cfg.cabecera_empresa) or "").strip().upper()
            if not emp:
                raise Rechazo(400, "invalid_request_error", f"«{p.consumidor}» factura por empresa: falta la "
                              f"cabecera {cfg.cabecera_empresa}", "sin_empresa")
            if not _EMPRESA_OK.match(emp) or emp not in pol.empresas:
                raise Rechazo(403, "permission_error", f"empresa «{emp[:16]}» no autorizada para «{p.consumidor}»: "
                              f"{sorted(pol.empresas)}", "empresa_no_autorizada")
            p.empresa = emp

        try:
            cuerpo = json.loads(crudo)
            assert isinstance(cuerpo, dict)
        except (ValueError, AssertionError):
            raise Rechazo(400, "invalid_request_error", "el cuerpo no es un objeto JSON", "json_invalido") from None

        p.modelo = str(cuerpo.get("model") or "?")
        p.stream = bool(cuerpo.get("stream"))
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
        texto = "\n".join(insp.textos)
        _riesgo, hits = scan_dlp(texto)
        secretos = scan_secretos(texto)
        p.dlp = sorted({h["kind"] for h in hits} | {h["kind"] for h in secretos})
        bloquean = sorted({h["kind"] for h in hits} & pol.dlp_bloquear)
        if "secreto" in pol.dlp_bloquear:
            bloquean += sorted({h["kind"] for h in secretos})
        if bloquean:
            raise Rechazo(403, "permission_error", f"DLP: el contenido lleva {bloquean}, que la política "
                          f"de «{p.consumidor}» no deja salir", "dlp_bloqueado", dlp=bloquean)

        # ── topes: se reserva la cota del coste en todas las cuentas ──
        k = cfg.eur_por_usd
        if pol.tope_eur is not None:
            p.cuentas.append((p.consumidor, clave_periodo(pol.periodo), pol.tope_eur / k))
        if p.empresa:
            p.cuentas.append((sujeto_empresa(p.consumidor, p.empresa), clave_periodo("mes"), pol.empresas[p.empresa]))
        p.tokens_estimados = estimar_tokens_entrada(insp, cfg.estimacion)
        p.reserva_usd = coste_maximo_usd(precio, p.tokens_estimados, mt)
        no_cabe = self.libro.reservar(p.cuentas, p.reserva_usd)
        if no_cabe:
            s, per, g, tope = no_cabe
            superado = g >= tope
            quien = p.empresa if s != p.consumidor else p.consumidor
            cab = {"x-should-retry": "false"}
            if per != "total":
                cab["retry-after"] = str(_segundos_a_fin_de_mes())
            raise Rechazo(429, "tope_gasto_superado",
                          (f"tope de gasto superado: «{quien}» lleva {g * k:.4f} € de {tope * k:.2f} € ({per})"
                           if superado else
                           f"esta petición podría costar hasta {p.reserva_usd * k:.4f} € y «{quien}» lleva "
                           f"{g * k:.4f} € de {tope * k:.2f} € ({per}, más lo que hay en vuelo)"),
                          "tope_superado" if superado else "tope_no_cabe",
                          gastado_eur=round(g * k, 6), tope_eur=round(tope * k, 2), periodo=per,
                          sujeto=quien, _cabeceras=cab)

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
            self.libro.cerrar(p.cuentas, p.reserva_usd, 0.0, llamada=False)
            raise Rechazo(502, "api_error", f"no se pudo hablar con Anthropic: {type(e).__name__}",
                          "error_red") from None
        finally:
            del cab, clave

        if resp.status_code != 200:
            contenido = await resp.aread() if p.stream else resp.content
            await resp.aclose()
            self.libro.cerrar(p.cuentas, p.reserva_usd, 0.0, llamada=False)
            self._registrar(p, f"anthropic_{resp.status_code}", eur_por_usd=k, status=resp.status_code)
            h = self._cabeceras(p, k)
            for x in ("request-id", "retry-after"):
                if x in resp.headers:
                    h[x] = resp.headers[x]
            return Response(contenido, status_code=resp.status_code, headers=h,
                            media_type=resp.headers.get("content-type", "application/json"))

        if not p.stream:
            try:
                usage = (resp.json() or {}).get("usage") or {}
            except ValueError:
                usage = {}
            real = coste_usd(precio, usage) if usage else p.reserva_usd
            self.libro.cerrar(p.cuentas, p.reserva_usd, real, llamada=True)
            self._registrar(p, "ok" if usage else "ok_sin_usage", usage, real, k, 200)
            h = self._cabeceras(p, k)
            h["X-SG-Coste-EUR"] = f"{real * k:.8f}"
            if "request-id" in resp.headers:
                h["request-id"] = resp.headers["request-id"]
            return Response(resp.content, status_code=200, headers=h, media_type="application/json")

        # streaming: se reenvía cada trozo tal cual y se cuenta al cerrar
        uso = UsoSSE()

        async def flujo() -> AsyncIterator[bytes]:
            try:
                async for trozo in resp.aiter_bytes():
                    uso.alimentar(trozo)
                    yield trozo
            finally:
                await resp.aclose()
                if uso.completo and uso.usage:
                    real, ver = coste_usd(precio, uso.usage), "ok"
                else:
                    # Cortado a medias: Anthropic cobra lo generado y aquí no se ha visto entero.
                    # Se apunta la cota (la reserva), lado seguro del tope.
                    real, ver = max(p.reserva_usd, coste_usd(precio, uso.usage)), "stream_incompleto"
                self.libro.cerrar(p.cuentas, p.reserva_usd, real, llamada=True)
                self._registrar(p, ver, uso.usage, real, k, 200)

        h = self._cabeceras(p, k)
        if "request-id" in resp.headers:
            h["request-id"] = resp.headers["request-id"]
        return StreamingResponse(flujo(), status_code=200, headers=h, media_type="text/event-stream")
