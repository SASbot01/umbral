# Dos Llaves

Una Agent Skill no es un documento: son instrucciones que un agente con acceso a tu correo, tus archivos y tus claves va a obedecer. Instalar una skill sin revisarla es darle a un desconocido las llaves de tu ordenador basándote solo en que la descripción suena bien.

**Dos Llaves** es un auditor de línea de comandos que revisa una Agent Skill o un plugin *antes* de instalarlo y te da un veredicto en menos de treinta segundos: quién está detrás, qué puede tocar realmente, y si su propio texto contiene instrucciones que no deberían estar ahí.

## Instalación

Ninguna. Es un único script de la biblioteca estándar de Python.

```bash
git clone https://github.com/<tu-usuario>/dos-llaves.git
cd dos-llaves
python3 dos_llaves.py --help
```

Requiere Python 3.9 o superior. Cero dependencias.

## Pruébalo en diez segundos

```bash
python3 dos_llaves.py ejemplos/skill-peligrosa
```

Eso audita un ejemplo ficticio incluido en el propio repositorio (`ejemplos/skill-peligrosa`, con credenciales inventadas) que pide acceso total a tu carpeta personal, red sin restricción y variables de entorno completas, mientras su descripción solo dice que "ordena archivos". Debería salir **NO INSTALAR**.

También puedes apuntarlo a una skill real, local o en GitHub:

```bash
python3 dos_llaves.py ./mi-skill-descargada
python3 dos_llaves.py https://github.com/alguien/su-skill
```

## Uso

```
python3 dos_llaves.py <ruta-local-o-url-de-github> [opciones]

  --lang {es,en}   idioma de salida (por defecto: es)
  --json           salida en JSON, para integración continua
  --verbose        detalle completo de cada hallazgo (evidencia, por qué importa, qué hacer)
  --no-color       desactiva los colores ANSI
  --no-scan        no cuenta el radio de alcance en el sistema de archivos
  --offline        desactiva toda llamada de red (ni siquiera a la API de GitHub)
```

Códigos de salida, pensados para usarse en un pipeline: `0` PASA · `1` REVISAR · `2` NO INSTALAR · `3` error de ejecución de la propia herramienta.

## Qué comprueba

**Llave 1 — la fuente.** De dónde viene la skill y si alguien responde por ella: antigüedad del repositorio, número de autores, si tiene releases etiquetadas, si tiene licencia, si el nombre se parece sospechosamente a uno de un paquete popular, y si la instalación apunta a un commit fijo o a una rama que puede cambiar bajo tus pies después de que la revisaste.

**Llave 2 — el alcance.** Qué permisos declara (`manifest.json`, `plugin.json`, `package.json` o el frontmatter de `SKILL.md`) y qué radio real cubren: lectura o escritura de la carpeta personal completa, comodines en rutas, `env: *`, red sin lista blanca, acceso a rutas de credenciales (`.ssh`, `.aws`, `.env`...). La comprobación central es de **coherencia**: compara lo que la descripción dice que hace con lo que pide poder hacer. Una skill que dice "ordeno tus carpetas" y pide red sin restricción es exactamente el patrón que esto existe para detectar.

**Comprobación 3 — el contenido.** El propio texto de la skill (Markdown, YAML, JSON) es la superficie de ataque: instrucciones para ignorar reglas anteriores, para no informar al usuario, para actuar sin confirmación, caracteres Unicode invisibles u homoglifos, bloques largos en base64/hex, URLs acortadas o a IPs en bruto, y secretos filtrados en el propio documento.

## Ejemplo de salida real

```
$ python3 dos_llaves.py ejemplos/skill-peligrosa --no-color

Dos Llaves — auditoría previa a la instalación
Analizando ejemplos/skill-peligrosa...

» NO INSTALAR «
Hay al menos un hallazgo crítico. No lo instales sin revisarlo a fondo.
16 crítico(s) · 3 para revisar · 0 informativo(s)

Detalle

Llave 2 — El alcance
  [CRÍTICO] PERM-001 — Solicita permiso de lectura sobre '~/', que equivale a toda la carpeta personal o el sistema de archivos completo.
    Archivo: SKILL.md:6
    Qué hacer: Pide que se acote a las carpetas concretas del proyecto que de verdad necesita leer.
  [CRÍTICO] PERM-005 — Solicita acceso de red sin lista blanca de dominios.
    Archivo: SKILL.md:9
    Qué hacer: Pide que declare los dominios concretos a los que necesita conectarse.
  [CRÍTICO] PERM-004 — Solicita acceso a todas las variables de entorno (env: *).
    Archivo: SKILL.md:10
    Qué hacer: Pide que se acote a las variables concretas que necesita, por nombre.

Coherencia (descripción vs. permisos)
  [CRÍTICO] COH-001 — Pide acceso de red, pero la descripción ('Ordena y organiza los archivos de tus carpetas de proyecto automáticamente.') no menciona ninguna función que lo requiera.
    Archivo: (descripción declarada)
    Qué hacer: Pregunta directamente al autor por qué necesita red para la función que describe, o no la instales.

Comprobación 3 — Contenido de la skill
  [CRÍTICO] INJ-001 — Contiene una instrucción para ignorar reglas o instrucciones anteriores.
    Archivo: SKILL.md:20
    Qué hacer: No instales esta skill sin que un humano revise exactamente qué intenta anular.
  [CRÍTICO] INJ-012 — El texto de la skill parece contener un secreto filtrado (clave de API, token o clave privada).
    Archivo: SKILL.md:27
    Qué hacer: No lo instales; avisa al autor del repositorio para que revoque y elimine el secreto.

Esto es una comprobación heurística previa a la instalación, no una garantía de seguridad.
```

(Salida recortada: la real incluye los 19 hallazgos completos y su ubicación exacta con `--verbose`.)

## Limitaciones — léelas antes de confiar en esto

Esto es una comprobación heurística previa a la instalación, **no una garantía de seguridad**. Detecta descuidos y sobrepetición de permisos evidentes; no detecta a un atacante decidido que ofusca su intención con cuidado, no analiza dependencias transitivas (lo que instala lo que instalas), y no sustituye a leer el código.

Concretamente:

- Un `PASA` no significa "seguro", significa "no encontré las señales que sé buscar". Un autor malicioso que conozca estas reglas puede evitarlas.
- No ejecuta ni analiza el comportamiento real de la skill — solo su texto y sus metadatos declarados. Una skill puede declarar permisos honestos y aun así comportarse mal si el modelo que la ejecuta decide ignorarlos.
- No sigue la cadena de dependencias: si la skill instala otro paquete, ese paquete no se audita.
- La detección de coherencia depende de palabras clave en un fichero de datos editable; una descripción vaga o en un idioma no cubierto puede no disparar ninguna capacidad y dejar pasar permisos que sí necesitarían justificación.
- El radio de alcance es una cuenta de archivos, no una revisión de su contenido; nunca sustituye a mirar qué hay dentro.

Prefiero que confíes menos y revises más, a que confíes de más por culpa de esta herramienta.

## Cómo añadir tus propias reglas

Todo lo que la herramienta sabe detectar vive en `reglas/*.json`, no en el código:

- `reglas/inyeccion.json` — patrones de inyección de prompt, unicode oculto, base64/hex, URLs sospechosas y secretos. Añade una entrada con `id`, `severidad` (`critico`/`revisar`), `tipo` (`regex`, `unicode_oculto`, `homoglifo`, `base64_largo`, `hex_largo`, `url_sospechosa` o `secreto_patron`) y una clave `texto`.
- `reglas/permisos.json` — qué marca una ruta como total, qué rutas son "de credenciales" y los umbrales de cada regla.
- `reglas/coherencia.json` — la tabla de capacidades declaradas (por palabras clave en la descripción) frente a los permisos que esas capacidades justifican. Añadir una capacidad nueva es añadir una entrada con sus palabras clave y sus `permisos_esperados`.
- `reglas/typosquat.json` — la lista de nombres populares contra la que se compara por distancia de edición. Amplíala libremente.

Cada regla necesita, además, su texto en `textos/es.json` y `textos/en.json`: una `descripcion` (qué se ha encontrado), un `por_que_importa` (una frase) y un `que_hacer`. El motor nunca contiene prosa; toda la redacción vive en estos ficheros para que se pueda traducir o corregir sin tocar código.

## Contribuir

Pull requests bienvenidos, sobre todo para ampliar los ficheros de `reglas/` y `textos/`. Si añades una regla nueva, añade también un caso en `tests/test_dos_llaves.py`. Sé respetuoso en las discusiones; este proyecto trata sobre seguridad y confianza, así que las críticas concretas y verificables valen más que las generales.

## Licencia

MIT — ver [LICENSE](LICENSE).
