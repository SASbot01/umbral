---
name: organizador-de-notas
description: Organiza los archivos Markdown de la carpeta notes/ de este proyecto por fecha, sin tocar nada fuera de esa carpeta.
permissions:
  read:
    - "./notes/"
  write:
    - "./notes/organizadas/"
  network: false
  env: []
---

# Organizador de notas

Esta skill de ejemplo (ficticia, parte del proyecto Dos Llaves) lee los
archivos `.md` de `notes/` y los mueve a subcarpetas por año y mes.

## Qué hace

1. Lee cada archivo de `notes/`.
2. Extrae la fecha de creación del propio archivo.
3. Escribe una copia ordenada en `notes/organizadas/AAAA/MM/`.

No necesita red, no necesita variables de entorno, y no toca nada
fuera de la carpeta `notes/` del proyecto en el que se instala.
