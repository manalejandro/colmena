# Datos críticos de Colmena

Este directorio contiene los datos que el vértice V5 (Resiliencia) copia y
verifica con la regla **3-2-1-1-0**:

- `transacciones.csv`: extracto sintético del núcleo transaccional.

En producción este directorio apuntaría a los volúmenes de datos reales o a
un snapshot consistente de la base de datos. Las copias se escriben en
`backups/` (configurable con `COLMENA_BACKUP_DIR`) y la copia `worm` queda
bloqueada durante el periodo de retención.
