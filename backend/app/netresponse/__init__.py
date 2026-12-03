"""Fase 7G: SOAR y respuesta de red controlada (docs/fase-7g-architecture.md).

Piezas puras (sin base de datos) que usa services/network_response_service.py:
- `catalog`: catálogo cerrado de capacidades, modos de ejecución y ejecutores.
- `protection`: direcciones que ningún control puede bloquear.
- `states`: máquina de estados de una solicitud.
- `material`: huella del alcance material al que se ligan las aprobaciones.
"""
