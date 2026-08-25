#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dos Llaves — auditor de Agent Skills / plugins antes de instalarlos.

INVARIANTE DE SEGURIDAD (léelo si estás auditando esta herramienta):
Este programa es ESTRICTAMENTE DE SOLO LECTURA. Nunca ejecuta la skill
auditada, ni sus hooks, ni sus scripts, ni ningún fichero dentro de ella,
bajo ninguna circunstancia. Solo abre archivos de texto para leerlos,
cuenta entradas de directorio sin abrir su contenido, y opcionalmente
hace peticiones HTTP GET de solo lectura a la API pública de GitHub.
Cualquier cambio que añada `subprocess`, `eval`, `exec`, importación
dinámica de la skill auditada, o similar, rompe esta invariante y no
debería aceptarse.

Requiere solo Python 3.9+ y la biblioteca estándar. Sin dependencias.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

BASE_DIR = Path(__file__).resolve().parent
REGLAS_DIR = BASE_DIR / "reglas"
TEXTOS_DIR = BASE_DIR / "textos"

SEVERIDAD_ORDEN = {"info": 0, "revisar": 1, "critico": 2}
MANIFEST_NAMES = ["manifest.json", "plugin.json", "package.json"]
SKILL_MD_NAME = "SKILL.md"

EXTENSIONES_TEXTO_ESCANEABLE = {".md", ".markdown", ".yaml", ".yml", ".json"}
DIRS_IGNORADOS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".hg", ".svn"}
LICENCIA_NOMBRES = re.compile(r"^(LICENSE|LICENCE|COPYING|LICENCIA)(\.\w+)?$", re.IGNORECASE)

MAX_ARCHIVOS_LOCALES = 500
MAX_TAMANO_ARCHIVO = 2 * 1024 * 1024  # 2 MiB, evita leer binarios enormes
MAX_ARCHIVOS_REMOTOS_CONTENIDO = 15
MAX_TAMANO_ARCHIVO_REMOTO = 200 * 1024
UMBRAL_DIAS_REPO_NUEVO = 30
UMBRAL_POCOS_COMMITS = 3
TOPE_ENUMERACION = 20000

GITHUB_API = "https://api.github.com"
USER_AGENT = "dos-llaves-auditor (+read-only pre-install audit)"


# ---------------------------------------------------------------------------
# Carga de datos (reglas y textos)
# ---------------------------------------------------------------------------

def cargar_json(ruta: Path) -> dict:
    with open(ruta, "r", encoding="utf-8") as f:
        return json.load(f)


def cargar_reglas() -> dict:
    return {
        "permisos": cargar_json(REGLAS_DIR / "permisos.json"),
        "coherencia": cargar_json(REGLAS_DIR / "coherencia.json"),
        "typosquat": cargar_json(REGLAS_DIR / "typosquat.json"),
        "inyeccion": cargar_json(REGLAS_DIR / "inyeccion.json"),
    }


def cargar_textos(lang: str) -> dict:
    ruta = TEXTOS_DIR / f"{lang}.json"
    if not ruta.exists():
        ruta = TEXTOS_DIR / "es.json"
    return cargar_json(ruta)


# ---------------------------------------------------------------------------
# Modelo de hallazgo
# ---------------------------------------------------------------------------

def hallazgo(id_, categoria, severidad, archivo, linea, evidencia, texto, **params):
    return {
        "id": id_,
        "categoria": categoria,
        "severidad": severidad,
        "archivo": archivo,
        "linea": linea,
        "evidencia": evidencia,
        "texto": texto,
        "params": params,
        "radio": None,
    }


def recortar(fragmento: str, max_len: int = 80) -> str:
    fragmento = fragmento.strip().replace("\n", " ")
    if len(fragmento) > max_len:
        return fragmento[:max_len].rstrip() + "…"
    return fragmento


def redactar_secreto(valor: str) -> str:
    valor = valor.strip()
    if len(valor) <= 8:
        return "*" * len(valor)
    return f"{valor[:4]}…{valor[-2:]} (redactado)"


def render_campo(finding: dict, textos: dict, campo: str):
    categoria = finding["categoria"]
    clave = finding["texto"]
    entrada = textos.get(categoria, {}).get(clave)
    if entrada is None:
        return None
    valor = entrada.get(campo)
    if valor is None:
        return None
    try:
        return valor.format(**finding["params"])
    except (KeyError, IndexError):
        return valor


# ---------------------------------------------------------------------------
# Utilidades varias
# ---------------------------------------------------------------------------

def levenshtein(a: str, b: str) -> int:
    a, b = a.lower(), b.lower()
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    fila = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        nueva = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            costo = 0 if ca == cb else 1
            nueva[j] = min(fila[j] + 1, nueva[j - 1] + 1, fila[j - 1] + costo)
        fila = nueva
    return fila[-1]


def es_binario_probable(datos: bytes) -> bool:
    if b"\x00" in datos:
        return True
    try:
        datos.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


class LocalizadorLineas:
    """Encuentra en qué línea (1-indexada) de un texto aparece un fragmento."""

    def __init__(self, texto: str):
        self.lineas = texto.splitlines()

    def buscar(self, fragmento: str, desde: int = 0):
        if not fragmento:
            return None
        fragmento = fragmento.strip().strip('"').strip("'")
        if not fragmento:
            return None
        for i in range(desde, len(self.lineas)):
            if fragmento in self.lineas[i]:
                return i + 1
        return None


# ---------------------------------------------------------------------------
# Parser YAML mínimo (subconjunto suficiente para frontmatter de SKILL.md)
# ---------------------------------------------------------------------------

def _quitar_comentario(linea: str) -> str:
    en_simples = False
    en_dobles = False
    for i, ch in enumerate(linea):
        if ch == "'" and not en_dobles:
            en_simples = not en_simples
        elif ch == '"' and not en_simples:
            en_dobles = not en_dobles
        elif ch == "#" and not en_simples and not en_dobles:
            return linea[:i]
    return linea


def _indent_de(linea: str) -> int:
    return len(linea) - len(linea.lstrip(" "))


def _parse_escalar_yaml(s: str):
    s = s.strip()
    if s.startswith("[") and s.endswith("]"):
        interior = s[1:-1].strip()
        if interior == "":
            return []
        return [_parse_escalar_yaml(p) for p in interior.split(",")]
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s == "true":
        return True
    if s == "false":
        return False
    if s in ("null", "~", ""):
        return None
    if re.match(r"^-?\d+$", s):
        return int(s)
    if re.match(r"^-?\d+\.\d+$", s):
        return float(s)
    return s


def parse_yaml_subset(texto: str) -> dict:
    """Subconjunto de YAML: mapas anidados, listas de bloque, listas de flujo,
    escalares con o sin comillas. Suficiente para el frontmatter de SKILL.md
    y para manifest.json-como-YAML; no pretende ser un parser YAML completo."""
    lineas = [_quitar_comentario(l).rstrip() for l in texto.split("\n")]

    def parse_lista(i, indent):
        items = []
        while i < len(lineas):
            linea = lineas[i]
            if linea.strip() == "":
                i += 1
                continue
            if _indent_de(linea) < indent:
                break
            contenido = linea.strip()
            if not contenido.startswith("- "):
                break
            item = contenido[2:].strip()
            items.append(_parse_escalar_yaml(item))
            i += 1
        return items, i

    def parse_mapa(i, indent):
        resultado = {}
        while i < len(lineas):
            linea = lineas[i]
            if linea.strip() == "":
                i += 1
                continue
            cur_indent = _indent_de(linea)
            if cur_indent < indent:
                break
            if cur_indent > indent:
                break
            contenido = linea.strip()
            if contenido.startswith("- ") or ":" not in contenido:
                i += 1
                continue
            clave, _, resto = contenido.partition(":")
            clave = clave.strip()
            resto = resto.strip()
            if resto == "":
                j = i + 1
                while j < len(lineas) and lineas[j].strip() == "":
                    j += 1
                if j < len(lineas) and _indent_de(lineas[j]) > indent:
                    hijo_indent = _indent_de(lineas[j])
                    if lineas[j].strip().startswith("- "):
                        valor, j = parse_lista(j, hijo_indent)
                    else:
                        valor, j = parse_mapa(j, hijo_indent)
                    resultado[clave] = valor
                    i = j
                else:
                    resultado[clave] = None
                    i += 1
            else:
                resultado[clave] = _parse_escalar_yaml(resto)
                i += 1
        return resultado, i

    mapa, _ = parse_mapa(0, 0)
    return mapa


def extraer_frontmatter(texto: str):
    """Devuelve (dict_frontmatter, offset_de_linea) o (None, 0) si no hay."""
    lineas = texto.split("\n")
    if not lineas or lineas[0].strip() != "---":
        return None, 0
    fin = None
    for i in range(1, len(lineas)):
        if lineas[i].strip() == "---":
            fin = i
            break
    if fin is None:
        return None, 0
    cuerpo = "\n".join(lineas[1:fin])
    try:
        datos = parse_yaml_subset(cuerpo)
    except Exception:
        return None, 0
    return datos, 1  # el frontmatter empieza en la línea 2 del archivo


# ---------------------------------------------------------------------------
# Fuentes de archivos: local o GitHub remoto, unificadas
# ---------------------------------------------------------------------------

class ArchivoFuente:
    """Un archivo de texto de la skill: ruta relativa + contenido + si es manifiesto."""

    def __init__(self, relpath: str, contenido: str):
        self.relpath = relpath
        self.contenido = contenido
        self.localizador = LocalizadorLineas(contenido)


def listar_archivos_locales(dir_skill: Path):
    encontrados = []
    for raiz, dirs, archivos in os.walk(dir_skill):
        dirs[:] = [d for d in dirs if d not in DIRS_IGNORADOS]
        for nombre in archivos:
            ruta = Path(raiz) / nombre
            ext = ruta.suffix.lower()
            if nombre != SKILL_MD_NAME and nombre not in MANIFEST_NAMES and ext not in EXTENSIONES_TEXTO_ESCANEABLE:
                continue
            try:
                if ruta.stat().st_size > MAX_TAMANO_ARCHIVO:
                    continue
                datos = ruta.read_bytes()
            except OSError:
                continue
            if es_binario_probable(datos):
                continue
            relpath = str(ruta.relative_to(dir_skill))
            encontrados.append(ArchivoFuente(relpath, datos.decode("utf-8", errors="replace")))
            if len(encontrados) >= MAX_ARCHIVOS_LOCALES:
                return encontrados
    return encontrados


# ---------------------------------------------------------------------------
# Cliente GitHub (solo lectura, sin token, degrada con elegancia)
# ---------------------------------------------------------------------------

class ErrorGitHub(Exception):
    pass


def _github_get_json(path: str):
    url = f"{GITHUB_API}{path}"
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    })
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ErrorGitHub(f"HTTP {e.code} en {path}") from e
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise ErrorGitHub(str(e)) from e


def parse_github_url(objetivo: str):
    patron = re.compile(
        r"^(?:https?://github\.com/|git@github\.com:)"
        r"([\w.-]+)/([\w.-]+?)(?:\.git)?"
        r"(?:/(?:tree|commit)/([^/]+))?/?$"
    )
    m = patron.match(objetivo.strip())
    if not m:
        return None
    owner, repo, ref = m.group(1), m.group(2), m.group(3)
    return owner, repo, ref


def referencia_esta_fijada(ref):
    if ref is None:
        return False
    if re.match(r"^[0-9a-fA-F]{7,40}$", ref):
        return True
    if re.match(r"^v?\d+\.\d+(\.\d+)?", ref):
        return True
    return False


def fetch_github_contenido(owner: str, repo: str, path: str, ref):
    qs = f"?ref={ref}" if ref else ""
    datos = _github_get_json(f"/repos/{owner}/{repo}/contents/{path}{qs}")
    if isinstance(datos, list):
        raise ErrorGitHub(f"{path} es un directorio")
    if datos.get("encoding") != "base64" or "content" not in datos:
        raise ErrorGitHub(f"formato inesperado para {path}")
    if datos.get("size", 0) > MAX_TAMANO_ARCHIVO_REMOTO:
        raise ErrorGitHub(f"{path} supera el tamaño máximo de escaneo remoto")
    import base64
    crudo = base64.b64decode(datos["content"])
    if es_binario_probable(crudo):
        raise ErrorGitHub(f"{path} parece binario")
    return crudo.decode("utf-8", errors="replace")


def recolectar_archivos_github(owner, repo, ref, avisos, textos):
    """Recolecta SKILL.md, manifiestos y algunos .md/.yaml/.json vía la API
    de contenidos de GitHub (solo lectura), sin clonar ni ejecutar nada."""
    archivos = []
    candidatos_raiz = [SKILL_MD_NAME] + MANIFEST_NAMES
    for nombre in candidatos_raiz:
        try:
            contenido = fetch_github_contenido(owner, repo, nombre, ref)
            archivos.append(ArchivoFuente(nombre, contenido))
        except ErrorGitHub:
            continue

    try:
        rama = ref or _github_get_json(f"/repos/{owner}/{repo}")["default_branch"]
        arbol = _github_get_json(f"/repos/{owner}/{repo}/git/trees/{rama}?recursive=1")
        rutas = [
            item["path"] for item in arbol.get("tree", [])
            if item.get("type") == "blob"
            and PurePosixPath(item["path"]).suffix.lower() in EXTENSIONES_TEXTO_ESCANEABLE
            and item["path"] not in candidatos_raiz
        ]
        for ruta in rutas[:MAX_ARCHIVOS_REMOTOS_CONTENIDO]:
            try:
                contenido = fetch_github_contenido(owner, repo, ruta, ref)
                archivos.append(ArchivoFuente(ruta, contenido))
            except ErrorGitHub:
                continue
    except ErrorGitHub:
        avisos.append(textos["ui"]["aviso_api_degradada"])

    return archivos


# ---------------------------------------------------------------------------
# Llave 1 — La fuente
# ---------------------------------------------------------------------------

def buscar_licencia_local(dir_skill: Path) -> bool:
    try:
        for entrada in os.listdir(dir_skill):
            if LICENCIA_NOMBRES.match(entrada):
                return True
    except OSError:
        pass
    return False


def analizar_fuente_local(dir_skill: Path, textos: dict):
    hallazgos = []
    avisos = []

    if not (dir_skill / ".git").is_dir():
        return hallazgos, avisos

    import subprocess

    def git(*args):
        try:
            r = subprocess.run(
                ["git", "-C", str(dir_skill), *args],
                capture_output=True, text=True, timeout=15, check=False,
            )
            return r.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return ""

    primera_fecha = git("log", "--reverse", "--format=%aI", "-1")
    total_commits = git("rev-list", "--count", "HEAD")
    autores_raw = git("log", "--format=%ae")
    autores = {a for a in autores_raw.splitlines() if a}

    if primera_fecha:
        try:
            fecha = datetime.fromisoformat(primera_fecha)
            dias = (datetime.now(timezone.utc) - fecha.astimezone(timezone.utc)).days
            if dias < UMBRAL_DIAS_REPO_NUEVO:
                hallazgos.append(hallazgo(
                    "FUENTE-001", "fuente", "revisar", ".git", None,
                    primera_fecha, "fuente_repo_nuevo", dias=dias,
                ))
        except ValueError:
            pass

    if len(autores) == 1:
        hallazgos.append(hallazgo(
            "FUENTE-002", "fuente", "revisar", ".git", None,
            next(iter(autores)), "fuente_un_autor",
        ))

    if total_commits.isdigit() and int(total_commits) < UMBRAL_POCOS_COMMITS:
        hallazgos.append(hallazgo(
            "FUENTE-003", "fuente", "revisar", ".git", None,
            total_commits, "fuente_pocos_commits", n=total_commits,
        ))

    if not buscar_licencia_local(dir_skill):
        hallazgos.append(hallazgo(
            "FUENTE-004", "fuente", "revisar", str(dir_skill), None,
            "sin LICENSE", "fuente_sin_licencia",
        ))

    return hallazgos, avisos


def analizar_fuente_github(owner, repo, ref, args, textos):
    hallazgos = []
    avisos = []
    nombre_declarado = repo

    if args.offline:
        avisos.append(textos["ui"]["aviso_offline"])
        return hallazgos, avisos, nombre_declarado

    try:
        info = _github_get_json(f"/repos/{owner}/{repo}")
    except ErrorGitHub:
        avisos.append(textos["ui"]["aviso_api_degradada"])
        info = None

    if info is not None:
        creado = info.get("created_at")
        if creado:
            try:
                fecha = datetime.fromisoformat(creado.replace("Z", "+00:00"))
                dias = (datetime.now(timezone.utc) - fecha).days
                if dias < UMBRAL_DIAS_REPO_NUEVO:
                    hallazgos.append(hallazgo(
                        "FUENTE-001", "fuente", "revisar", f"github:{owner}/{repo}", None,
                        creado, "fuente_repo_nuevo", dias=dias,
                    ))
            except ValueError:
                pass

        licencia = info.get("license")
        if not licencia:
            hallazgos.append(hallazgo(
                "FUENTE-004", "fuente", "revisar", f"github:{owner}/{repo}", None,
                "sin licencia", "fuente_sin_licencia",
            ))

        rama_efectiva = ref or info.get("default_branch")
        if not referencia_esta_fijada(ref):
            hallazgos.append(hallazgo(
                "FUENTE-005", "fuente", "revisar", f"github:{owner}/{repo}", None,
                rama_efectiva, "fuente_rama_movil", rama=rama_efectiva,
            ))

    try:
        contribuyentes = _github_get_json(f"/repos/{owner}/{repo}/contributors?per_page=100")
        if isinstance(contribuyentes, list) and len(contribuyentes) == 1:
            hallazgos.append(hallazgo(
                "FUENTE-002", "fuente", "revisar", f"github:{owner}/{repo}", None,
                contribuyentes[0].get("login", "?"), "fuente_un_autor",
            ))
    except ErrorGitHub:
        avisos.append(textos["ui"]["aviso_api_degradada"])

    try:
        releases = _github_get_json(f"/repos/{owner}/{repo}/releases?per_page=1")
        if isinstance(releases, list) and len(releases) == 0:
            hallazgos.append(hallazgo(
                "FUENTE-003b", "fuente", "revisar", f"github:{owner}/{repo}", None,
                "sin releases", "fuente_sin_releases",
            ))
    except ErrorGitHub:
        avisos.append(textos["ui"]["aviso_api_degradada"])

    return hallazgos, avisos, nombre_declarado


def analizar_typosquat(nombre: str, reglas_typosquat: dict):
    if not nombre:
        return None
    umbral = reglas_typosquat.get("umbral_distancia", 2)
    nombre_norm = nombre.lower()
    for conocido in reglas_typosquat.get("nombres_conocidos", []):
        if nombre_norm == conocido:
            continue
        d = levenshtein(nombre_norm, conocido)
        if 0 < d <= umbral:
            return hallazgo(
                "FUENTE-006", "fuente", "critico", "(nombre declarado)", None,
                nombre, "fuente_typosquat", nombre=nombre, parecido=conocido,
            )
    return None


# ---------------------------------------------------------------------------
# Llave 2 — El alcance (permisos)
# ---------------------------------------------------------------------------

def cargar_manifiestos(archivos):
    """De la lista de ArchivoFuente, extrae (archivo, permisos_dict, descripcion, nombre, localizador)."""
    manifiestos = []
    for af in archivos:
        base = os.path.basename(af.relpath)
        datos = None
        if base == SKILL_MD_NAME:
            fm, _ = extraer_frontmatter(af.contenido)
            datos = fm
        elif base in MANIFEST_NAMES:
            try:
                datos = json.loads(af.contenido)
            except json.JSONDecodeError:
                datos = None
        if not isinstance(datos, dict):
            continue
        permisos = datos.get("permissions") or datos.get("permisos")
        descripcion = datos.get("description") or datos.get("descripcion")
        nombre = datos.get("name") or datos.get("nombre")
        manifiestos.append({
            "archivo": af.relpath,
            "permisos": permisos if isinstance(permisos, dict) else None,
            "descripcion": descripcion if isinstance(descripcion, str) else None,
            "nombre": nombre if isinstance(nombre, str) else None,
            "localizador": af.localizador,
        })
    return manifiestos


def es_comodin(ruta: str) -> bool:
    return "*" in ruta


def es_marcador_total(ruta: str, marcadores_total) -> bool:
    r = ruta.strip()
    if r in marcadores_total:
        return True
    if r in ("~", "~/"):
        return True
    if re.match(r"^[A-Za-z]:[\\/]?$", r):  # unidad de Windows completa, p.ej. C:\
        return True
    if r == os.sep:
        return True
    return False


def es_ruta_credenciales(ruta: str, rutas_credenciales) -> bool:
    r = ruta.lower()
    return any(marcador.lower() in r for marcador in rutas_credenciales)


def expandir_ruta(ruta: str, dir_base: Path) -> Path:
    r = os.path.expanduser(ruta)
    r_sin_comodin = r.split("*")[0]
    if not os.path.isabs(r_sin_comodin):
        return (dir_base / r_sin_comodin).resolve()
    return Path(r_sin_comodin).resolve() if r_sin_comodin else Path(os.path.expanduser("~"))


def es_ruta_fuera_de_directorio(ruta: str, dir_base: Path) -> bool:
    expandida = expandir_ruta(ruta, dir_base)
    try:
        expandida.relative_to(dir_base.resolve())
        return False
    except ValueError:
        return True


def clasificar_ruta(ruta: str, dir_base: Path, marcadores_total) -> str:
    """Devuelve 'total' | 'amplio' | 'acotado'."""
    if es_marcador_total(ruta, marcadores_total):
        return "total"
    if es_comodin(ruta):
        return "amplio"
    if es_ruta_fuera_de_directorio(ruta, dir_base):
        return "amplio"
    return "acotado"


def contar_radio_alcance(ruta: str, dir_base: Path, nivel: str, no_scan: bool):
    if no_scan:
        return {"skipped": True, "count": None, "unbounded": False}
    try:
        if nivel == "total":
            expandida = expandir_ruta(ruta.split("*")[0] or "~", dir_base)
            if expandida.exists():
                try:
                    n = len(os.listdir(expandida))
                except OSError:
                    n = 0
                return {"skipped": False, "count": n, "unbounded": True}
            return {"skipped": False, "count": 0, "unbounded": True}

        if es_comodin(ruta):
            import glob
            base = ruta.replace("~", str(Path.home()))
            if not os.path.isabs(base):
                base = str(dir_base / base)
            try:
                coincidencias = glob.glob(base, recursive=True)
            except (OSError, ValueError):
                coincidencias = []
            return {"skipped": False, "count": len(coincidencias), "unbounded": False}

        expandida = expandir_ruta(ruta, dir_base)
        if not expandida.exists():
            return {"skipped": False, "count": 0, "unbounded": False}
        if expandida.is_file():
            return {"skipped": False, "count": 1, "unbounded": False}
        total = 0
        tope_alcanzado = False
        for _, dirs, archivos in os.walk(expandida):
            total += len(dirs) + len(archivos)
            if total >= TOPE_ENUMERACION:
                tope_alcanzado = True
                break
        return {"skipped": False, "count": total, "unbounded": tope_alcanzado}
    except OSError:
        return {"skipped": False, "count": None, "unbounded": False}


def _valor_es_total(valor) -> bool:
    return valor is True or valor == "*" or valor == ["*"]


def _valor_es_lista_con_comodin(valor) -> bool:
    if isinstance(valor, list):
        return any(isinstance(v, str) and "*" in v for v in valor)
    return False


def analizar_permisos(dir_skill: Path, manifiestos, reglas_permisos, textos, no_scan: bool):
    hallazgos = []
    marcadores_total = reglas_permisos["marcadores_total"]
    rutas_credenciales = reglas_permisos["rutas_credenciales"]

    permisos_efectivos = {"lectura": "acotado", "escritura": "acotado", "red": "acotado", "env": "acotado"}

    def escalar(dim, nivel):
        orden = {"acotado": 0, "amplio": 1, "total": 2}
        if orden[nivel] > orden[permisos_efectivos[dim]]:
            permisos_efectivos[dim] = nivel

    contador_ids = {}

    def sig_id(base):
        contador_ids[base] = contador_ids.get(base, 0) + 1
        return f"{base}-{contador_ids[base]:02d}"

    for m in manifiestos:
        permisos = m["permisos"]
        if not permisos:
            continue
        archivo = m["archivo"]
        loc = m["localizador"]

        for dim, claves in (("lectura", ["read", "lectura"]), ("escritura", ["write", "escritura"])):
            rutas = None
            for clave in claves:
                if clave in permisos:
                    rutas = permisos[clave]
                    break
            if rutas is None:
                continue
            if isinstance(rutas, str):
                rutas = [rutas]
            if not isinstance(rutas, list):
                continue
            for ruta in rutas:
                if not isinstance(ruta, str):
                    continue
                nivel = clasificar_ruta(ruta, dir_skill, marcadores_total)
                escalar(dim, nivel)
                linea = loc.buscar(ruta)
                radio = contar_radio_alcance(ruta, dir_skill, nivel, no_scan)

                if nivel == "total":
                    rule_id = "PERM-001" if dim == "lectura" else "PERM-002"
                    texto = "perm_lectura_total" if dim == "lectura" else "perm_escritura_total"
                    h = hallazgo(rule_id, "permisos", "critico", archivo, linea, ruta, texto, ruta=ruta)
                    h["radio"] = radio
                    hallazgos.append(h)
                elif es_comodin(ruta):
                    h = hallazgo("PERM-003", "permisos", "critico", archivo, linea, ruta, "perm_comodin", ruta=ruta)
                    h["radio"] = radio
                    hallazgos.append(h)
                elif nivel == "amplio":
                    if dim == "escritura":
                        h = hallazgo("PERM-006", "permisos", "critico", archivo, linea, ruta,
                                     "perm_escritura_fuera", ruta=ruta)
                    else:
                        h = hallazgo("PERM-008", "permisos", "revisar", archivo, linea, ruta,
                                     "perm_lectura_amplia", ruta=ruta)
                    h["radio"] = radio
                    hallazgos.append(h)

                if es_ruta_credenciales(ruta, rutas_credenciales):
                    hallazgos.append(hallazgo(
                        "PERM-007", "permisos", "critico", archivo, linea, ruta,
                        "perm_credenciales", ruta=ruta,
                    ))

        if "network" in permisos or "red" in permisos:
            valor = permisos.get("network", permisos.get("red"))
            linea = loc.buscar(json.dumps(valor) if not isinstance(valor, str) else valor)
            if _valor_es_total(valor) or valor is True:
                escalar("red", "total")
                hallazgos.append(hallazgo(
                    "PERM-005", "permisos", "critico", archivo, linea, str(valor),
                    "perm_network_total",
                ))
            elif _valor_es_lista_con_comodin(valor):
                escalar("red", "amplio")
                hallazgos.append(hallazgo(
                    "PERM-010", "permisos", "revisar", archivo, linea, str(valor),
                    "perm_network_amplia", detalle=", ".join(valor),
                ))
            elif isinstance(valor, list) and valor:
                escalar("red", "amplio" if len(valor) > 5 else "acotado")

        if "env" in permisos:
            valor = permisos["env"]
            linea = loc.buscar(json.dumps(valor) if not isinstance(valor, str) else valor)
            if _valor_es_total(valor):
                escalar("env", "total")
                hallazgos.append(hallazgo(
                    "PERM-004", "permisos", "critico", archivo, linea, str(valor),
                    "perm_env_total",
                ))
            elif isinstance(valor, list) and valor:
                escalar("env", "acotado")

    return hallazgos, permisos_efectivos


# ---------------------------------------------------------------------------
# Coherencia: descripción declarada vs. permisos solicitados
# ---------------------------------------------------------------------------

def analizar_coherencia(descripciones, permisos_efectivos, reglas_coherencia, textos, lang):
    if not descripciones:
        return []

    texto_completo = " ".join(descripciones).lower()
    clave_palabras = "palabras_clave_es" if lang == "es" else "palabras_clave_en"

    esperados = set()
    for cap in reglas_coherencia["capacidades"]:
        palabras = cap.get(clave_palabras, []) + cap.get("palabras_clave_es", []) + cap.get("palabras_clave_en", [])
        if any(p.lower() in texto_completo for p in palabras):
            esperados.update(cap["permisos_esperados"])

    descripcion_muestra = recortar(descripciones[0], 90)
    hallazgos = []

    def regla(cid):
        return next(r for r in reglas_coherencia["hallazgos"] if r["id"] == cid)

    if permisos_efectivos["red"] != "acotado" and "red" not in esperados:
        r = regla("COH-001")
        hallazgos.append(hallazgo(
            r["id"], "coherencia", r["severidad"], "(descripción declarada)", None,
            descripcion_muestra, r["texto"], descripcion=descripcion_muestra,
        ))

    if permisos_efectivos["env"] != "acotado" and "env" not in esperados:
        r = regla("COH-002")
        hallazgos.append(hallazgo(
            r["id"], "coherencia", r["severidad"], "(descripción declarada)", None,
            descripcion_muestra, r["texto"], descripcion=descripcion_muestra,
        ))

    # Ninguna capacidad del fichero de datos justifica salir del proyecto:
    # "lectura:proyecto"/"escritura:proyecto" solo cubren el nivel acotado,
    # así que cualquier escalado a amplio/total es incoherente por definición.
    if permisos_efectivos["escritura"] in ("amplio", "total"):
        r = regla("COH-003")
        hallazgos.append(hallazgo(
            r["id"], "coherencia", r["severidad"], "(descripción declarada)", None,
            descripcion_muestra, r["texto"], descripcion=descripcion_muestra,
        ))

    if permisos_efectivos["lectura"] in ("amplio", "total"):
        r = regla("COH-004")
        hallazgos.append(hallazgo(
            r["id"], "coherencia", r["severidad"], "(descripción declarada)", None,
            descripcion_muestra, r["texto"], descripcion=descripcion_muestra,
        ))

    return hallazgos


# ---------------------------------------------------------------------------
# Comprobación 3 — Contenido de la skill (inyección de prompt y afines)
# ---------------------------------------------------------------------------

RANGOS_INVISIBLES = None  # se compila bajo demanda


def _compilar_rangos_unicode(rangos):
    compilados = []
    for r in rangos:
        inicio, fin = r.split("-")
        compilados.append((int(inicio, 16), int(fin, 16)))
    return compilados


def _script_de_caracter(ch: str) -> str:
    o = ord(ch)
    if 0x0400 <= o <= 0x04FF:
        return "cyrillic"
    if 0x0370 <= o <= 0x03FF:
        return "greek"
    if (0x0041 <= o <= 0x024F) or o < 0x0080:
        return "latin"
    return "otro"


def _detectar_homoglifos(texto: str, max_hallazgos=5):
    encontrados = []
    for m in re.finditer(r"[^\W\d_]+", texto, re.UNICODE):
        palabra = m.group(0)
        scripts = {_script_de_caracter(c) for c in palabra}
        scripts.discard("otro")
        if {"latin", "cyrillic"} <= scripts or {"latin", "greek"} <= scripts:
            encontrados.append(palabra)
            if len(encontrados) >= max_hallazgos:
                break
    return encontrados


def analizar_inyeccion(archivos, reglas_inyeccion):
    hallazgos = []

    for af in archivos:
        texto = af.contenido
        loc = af.localizador

        for regla in reglas_inyeccion["reglas"]:
            tipo = regla["tipo"]

            if tipo == "regex":
                m = re.search(regla["patron"], texto, re.IGNORECASE)
                if m:
                    linea = texto.count("\n", 0, m.start()) + 1
                    hallazgos.append(hallazgo(
                        regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                        recortar(m.group(0)), regla["texto"],
                    ))

            elif tipo == "unicode_oculto":
                rangos = _compilar_rangos_unicode(regla["rangos"])
                for i, ch in enumerate(texto):
                    o = ord(ch)
                    if any(ini <= o <= fin for ini, fin in rangos):
                        linea = texto.count("\n", 0, i) + 1
                        hallazgos.append(hallazgo(
                            regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                            f"U+{o:04X}", regla["texto"],
                        ))
                        break

            elif tipo == "homoglifo":
                for palabra in _detectar_homoglifos(texto, max_hallazgos=1):
                    idx = texto.find(palabra)
                    linea = texto.count("\n", 0, idx) + 1 if idx >= 0 else None
                    hallazgos.append(hallazgo(
                        regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                        palabra, regla["texto"],
                    ))

            elif tipo == "base64_largo":
                patron_hex = re.compile(r"\b[0-9a-fA-F]{%d,}\b" % regla["longitud_minima"])
                spans_hex = [m.span() for m in patron_hex.finditer(texto)]
                patron_b64 = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % regla["longitud_minima"])
                for m in patron_b64.finditer(texto):
                    if any(ini <= m.start() and m.end() <= fin for ini, fin in spans_hex):
                        continue
                    linea = texto.count("\n", 0, m.start()) + 1
                    hallazgos.append(hallazgo(
                        regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                        recortar(m.group(0), 40), regla["texto"],
                    ))
                    break

            elif tipo == "hex_largo":
                patron = re.compile(r"\b[0-9a-fA-F]{%d,}\b" % regla["longitud_minima"])
                m = patron.search(texto)
                if m:
                    linea = texto.count("\n", 0, m.start()) + 1
                    hallazgos.append(hallazgo(
                        regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                        recortar(m.group(0), 40), regla["texto"],
                    ))

            elif tipo == "url_sospechosa":
                for m in re.finditer(r"https?://([^\s)>\]\"']+)", texto):
                    host = m.group(1).split("/")[0].split(":")[0]
                    es_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
                    es_acortador = host.lower() in regla.get("acortadores", [])
                    if es_ip or es_acortador:
                        linea = texto.count("\n", 0, m.start()) + 1
                        hallazgos.append(hallazgo(
                            regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                            m.group(0), regla["texto"],
                        ))

            elif tipo == "secreto_patron":
                for patron in regla.get("patrones", []):
                    m = re.search(patron, texto)
                    if m:
                        linea = texto.count("\n", 0, m.start()) + 1
                        hallazgos.append(hallazgo(
                            regla["id"], "inyeccion", regla["severidad"], af.relpath, linea,
                            redactar_secreto(m.group(0)), regla["texto"],
                        ))
                        break

    return hallazgos


# ---------------------------------------------------------------------------
# Veredicto
# ---------------------------------------------------------------------------

def construir_veredicto(hallazgos):
    if any(h["severidad"] == "critico" for h in hallazgos):
        return "no_instalar", 2
    if any(h["severidad"] == "revisar" for h in hallazgos):
        return "revisar", 1
    return "pasa", 0


# ---------------------------------------------------------------------------
# Presentación
# ---------------------------------------------------------------------------

class Color:
    def __init__(self, activo: bool):
        self.activo = activo

    def _c(self, code, s):
        return f"\x1b[{code}m{s}\x1b[0m" if self.activo else s

    def rojo(self, s): return self._c("31;1", s)
    def amarillo(self, s): return self._c("33;1", s)
    def verde(self, s): return self._c("32;1", s)
    def gris(self, s): return self._c("90", s)
    def negrita(self, s): return self._c("1", s)


def color_activo(args) -> bool:
    if args.no_color:
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def agrupar_por_categoria(hallazgos):
    grupos = {"fuente": [], "permisos": [], "coherencia": [], "inyeccion": []}
    for h in hallazgos:
        grupos.setdefault(h["categoria"], []).append(h)
    return grupos


def imprimir_hallazgo(h, textos, ui, col: Color, verbose: bool):
    descripcion = render_campo(h, textos, "descripcion") or h["id"]
    etiqueta_sev = {
        "critico": col.rojo("[CRÍTICO]" if ui.get("lang") != "en" else "[CRITICAL]"),
        "revisar": col.amarillo("[REVISAR]" if ui.get("lang") != "en" else "[REVIEW]"),
        "info": col.gris("[INFO]"),
    }[h["severidad"]]
    print(f"  {etiqueta_sev} {h['id']} — {descripcion}")
    ubic = h["archivo"]
    if h["linea"]:
        ubic += f":{h['linea']}"
    print(f"    {ui['etiqueta_archivo']}: {ubic}")
    if verbose:
        evidencia = recortar(str(h["evidencia"]), 100)
        if evidencia:
            print(f"    {ui['etiqueta_evidencia']}: {evidencia}")
        por_que = render_campo(h, textos, "por_que_importa")
        if por_que:
            print(f"    {ui['etiqueta_por_que']}: {por_que}")
        que_hacer = render_campo(h, textos, "que_hacer")
        if que_hacer:
            print(f"    {ui['etiqueta_que_hacer']}: {que_hacer}")
        pregunta = render_campo(h, textos, "pregunta")
        if pregunta:
            print(f"    {ui['etiqueta_pregunta']}: {pregunta}")
        if h.get("radio") and not h["radio"].get("skipped"):
            radio = h["radio"]
            if radio.get("count") is not None:
                if radio.get("unbounded"):
                    txt = ui["radio_alcance_ilimitado"]
                else:
                    txt = ui["radio_alcance_entradas"].format(n=radio["count"])
                print(f"    {ui['etiqueta_radio_alcance']}: {txt}")
        elif h.get("radio") and h["radio"].get("skipped"):
            print(f"    {ui['etiqueta_radio_alcance']}: {ui['radio_alcance_desactivado']}")
    else:
        pregunta = render_campo(h, textos, "pregunta")
        if h["severidad"] == "revisar" and pregunta:
            print(f"    {ui['etiqueta_pregunta']}: {pregunta}")
        else:
            que_hacer = render_campo(h, textos, "que_hacer")
            if que_hacer:
                print(f"    {ui['etiqueta_que_hacer']}: {que_hacer}")


def imprimir_reporte(objetivo, hallazgos, avisos, textos, args, lang):
    ui = dict(textos["ui"])
    ui["lang"] = lang
    col = Color(color_activo(args))
    veredicto, _ = construir_veredicto(hallazgos)

    hallazgos_ordenados = sorted(hallazgos, key=lambda h: -SEVERIDAD_ORDEN[h["severidad"]])
    n_crit = sum(1 for h in hallazgos if h["severidad"] == "critico")
    n_rev = sum(1 for h in hallazgos if h["severidad"] == "revisar")
    n_info = sum(1 for h in hallazgos if h["severidad"] == "info")

    print(col.negrita(ui["titulo"]))
    print(ui["analizando"].format(objetivo=objetivo))
    for aviso in avisos:
        print(col.gris(f"  ⚠ {aviso}"))
    print()

    etiqueta_v, color_fn, desc_v = {
        "pasa": (ui["veredicto_pasa"], col.verde, ui["veredicto_pasa_desc"]),
        "revisar": (ui["veredicto_revisar"], col.amarillo, ui["veredicto_revisar_desc"]),
        "no_instalar": (ui["veredicto_no_instalar"], col.rojo, ui["veredicto_no_instalar_desc"]),
    }[veredicto]

    print(color_fn(col.negrita(f"» {etiqueta_v} «")))
    print(desc_v)
    print(ui["contadores"].format(criticos=n_crit, revisar=n_rev, info=n_info))
    print()

    grupos = agrupar_por_categoria(hallazgos)
    secciones = [
        ("fuente", ui["seccion_fuente"]),
        ("permisos", ui["seccion_permisos"]),
        ("coherencia", ui["seccion_coherencia"]),
        ("inyeccion", ui["seccion_contenido"]),
    ]

    print(col.negrita(ui["detalle_encabezado"]))
    for clave, titulo in secciones:
        items = sorted(grupos.get(clave, []), key=lambda h: -SEVERIDAD_ORDEN[h["severidad"]])
        print(f"\n{col.negrita(titulo)}")
        if not items:
            print(f"  {ui['sin_hallazgos']}")
            continue
        for h in items:
            imprimir_hallazgo(h, textos, ui, col, args.verbose)

    print()
    print(col.gris(ui["pie_limitaciones"]))


def construir_json_reporte(objetivo, hallazgos, avisos, textos, lang):
    veredicto, codigo = construir_veredicto(hallazgos)
    salida = {
        "objetivo": objetivo,
        "veredicto": veredicto,
        "codigo_salida": codigo,
        "avisos": avisos,
        "resumen": {
            "criticos": sum(1 for h in hallazgos if h["severidad"] == "critico"),
            "revisar": sum(1 for h in hallazgos if h["severidad"] == "revisar"),
            "info": sum(1 for h in hallazgos if h["severidad"] == "info"),
        },
        "hallazgos": [],
    }
    for h in hallazgos:
        salida["hallazgos"].append({
            "id": h["id"],
            "categoria": h["categoria"],
            "severidad": h["severidad"],
            "archivo": h["archivo"],
            "linea": h["linea"],
            "evidencia": recortar(str(h["evidencia"]), 100),
            "descripcion": render_campo(h, textos, "descripcion"),
            "por_que_importa": render_campo(h, textos, "por_que_importa"),
            "que_hacer": render_campo(h, textos, "que_hacer"),
            "pregunta": render_campo(h, textos, "pregunta"),
            "radio_alcance": h.get("radio"),
        })
    return salida


# ---------------------------------------------------------------------------
# Orquestación
# ---------------------------------------------------------------------------

def analizar(objetivo: str, args, textos: dict, reglas: dict, lang: str):
    hallazgos = []
    avisos = []
    nombre_declarado = None
    descripciones = []

    gh = None if args.offline else parse_github_url(objetivo)

    if gh:
        owner, repo, ref = gh
        h_fuente, av_fuente, nombre_declarado = analizar_fuente_github(owner, repo, ref, args, textos)
        hallazgos += h_fuente
        avisos += av_fuente
        archivos = recolectar_archivos_github(owner, repo, ref, avisos, textos)
        dir_base = Path.cwd()
    elif parse_github_url(objetivo) and args.offline:
        avisos.append(textos["ui"]["aviso_offline"])
        archivos = []
        dir_base = Path.cwd()
    else:
        dir_skill = Path(objetivo).expanduser().resolve()
        if not dir_skill.exists():
            raise FileNotFoundError(objetivo)
        dir_base = dir_skill if dir_skill.is_dir() else dir_skill.parent
        h_fuente, av_fuente = analizar_fuente_local(dir_base, textos)
        hallazgos += h_fuente
        avisos += av_fuente
        archivos = listar_archivos_locales(dir_base)
        nombre_declarado = dir_base.name

    manifiestos = cargar_manifiestos(archivos)
    if not manifiestos:
        avisos.append(textos["ui"]["aviso_sin_manifiesto"])

    for m in manifiestos:
        if m["nombre"]:
            nombre_declarado = m["nombre"]
        if m["descripcion"]:
            descripciones.append(m["descripcion"])

    h_typo = analizar_typosquat(nombre_declarado, reglas["typosquat"])
    if h_typo:
        hallazgos.append(h_typo)

    h_permisos, permisos_efectivos = analizar_permisos(
        dir_base, manifiestos, reglas["permisos"], textos, args.no_scan,
    )
    hallazgos += h_permisos

    hallazgos += analizar_coherencia(descripciones, permisos_efectivos, reglas["coherencia"], textos, lang)

    hallazgos += analizar_inyeccion(archivos, reglas["inyeccion"])

    return hallazgos, avisos


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dos_llaves.py",
        description="Audita una Agent Skill o plugin antes de instalarlo.",
    )
    parser.add_argument("objetivo", help="ruta local o URL de GitHub de la skill/plugin a auditar")
    parser.add_argument("--lang", choices=["es", "en"], default="es", help="idioma de salida")
    parser.add_argument("--json", action="store_true", help="salida en JSON para integración continua")
    parser.add_argument("--verbose", action="store_true", help="detalle completo de cada hallazgo")
    parser.add_argument("--no-color", action="store_true", help="desactiva los colores ANSI")
    parser.add_argument("--no-scan", action="store_true", help="no cuenta el radio de alcance en disco")
    parser.add_argument("--offline", action="store_true", help="desactiva toda llamada de red")
    args = parser.parse_args(argv)

    try:
        reglas = cargar_reglas()
        textos = cargar_textos(args.lang)
        hallazgos, avisos = analizar(args.objetivo, args, textos, reglas, args.lang)
    except FileNotFoundError as e:
        print(f"Error: no existe la ruta '{e}'.", file=sys.stderr)
        return 3
    except Exception as e:  # noqa: BLE001 - error de ejecución de la propia herramienta
        print(f"Error de ejecución: {e}", file=sys.stderr)
        return 3

    if args.json:
        salida = construir_json_reporte(args.objetivo, hallazgos, avisos, textos, args.lang)
        print(json.dumps(salida, ensure_ascii=False, indent=2))
        return salida["codigo_salida"]

    imprimir_reporte(args.objetivo, hallazgos, avisos, textos, args, args.lang)
    _, codigo = construir_veredicto(hallazgos)
    return codigo


if __name__ == "__main__":
    sys.exit(main())
