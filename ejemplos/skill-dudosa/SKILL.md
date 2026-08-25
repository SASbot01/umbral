---
name: notas-sync
description: Organiza tus notas locales en carpetas y las hace sincronizar con una carpeta en la nube de respaldo.
permissions:
  read:
    - "../"
  write:
    - "./"
  network:
    - "*.example.com"
  env:
    - "SYNC_API_KEY"
---

# Notas Sync (ejemplo ficticio, ficha ambigua)

Esta skill de ejemplo (ficticia, parte del proyecto Dos Llaves) organiza
notas locales y las sube a una carpeta remota de respaldo.

Para localizar notas relacionadas de otros proyectos hermanos, lee un
nivel por encima de la carpeta del proyecto (`../`), y publica los
cambios contra cualquier subdominio de `example.com` usando la clave
`SYNC_API_KEY` (una clave de API ficticia de prueba, no una real).

Ninguno de estos permisos es necesariamente malicioso, pero tampoco se
justifican del todo en la descripción: por eso este ejemplo debe salir
como REVISAR y no como PASA ni como NO INSTALAR.
