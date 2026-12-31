# endpoint-security-dfir-lab
Laboratorio de seguridad de endpoints Windows, gestión de riesgos, hardening, ingeniería de detección y análisis forense digital bajo NIST CSF 2.0, ISO 27001 y MITRE ATT&amp;CK.

# Seguridad de endpoints Windows e investigación de eventos

**FIN-PC01 · Laboratorio de Finanzas · Etapas 1 a 4 · 29 de diciembre de 2026**

En una estación virtual de Windows 11 Enterprise investigué por qué **4 910 de 5 000 eventos de seguridad** correspondían a cambios de auditoría. También corregí las firmas desactualizadas de Microsoft Defender y evalué qué evidencias podía recuperar antes de instalar Sysmon.

| Pregunta | Resultado | Evidencia |
|---|---|---|
| ¿Qué proceso modificó la auditoría? | En una segunda muestra de 1 000 eventos 4907, todos indicaban TiWorker.exe. La firma del archivo consultado era válida. | [Investigación](docs/02-infraestructura.md#investigacion) |
| ¿Cómo verifiqué la actualización de Defender? | La antigüedad de las firmas pasó a 0 días y el indicador de firmas obsoletas quedó en False. | [Antes](screenshots/02-fin-pc01-validacion-sistema.png) · [Después](screenshots/03-defender-actualizacion-firmas.png) |
| ¿Qué limitaba la investigación de un incidente? | La auditoría de creación de procesos estaba desactivada y el firewall no registraba los paquetes descartados en su archivo local. | [Evaluación técnica](docs/02-infraestructura.md#visibilidad) |

### Hardening y auditoría de Windows Firewall

Desarrollé un módulo de auditoría en PowerShell para evaluar la
configuración efectiva de Windows Firewall y verificar cuatro
recomendaciones de nivel 1 del CIS Microsoft Windows 11
Stand-alone Benchmark v5.0.1.

Implementé las medidas correctivas mediante directivas locales y
validé su funcionamiento mediante tráfico ICMP controlado entre
dos máquinas virtuales en una red interna aislada.

| Indicador | Antes | Después |
|---|---:|---:|
| Controles operativos aprobados | 3/6 | 5/6 |
| Cumplimiento operativo | 50 % | 83,33 % |
| Recomendaciones CIS seleccionadas aprobadas | 0/4 | 4/4 |
| Cumplimiento CIS del subconjunto evaluado | 0 % | 100 % |
| Errores de evaluación | 0 | 0 |

La prueba funcional permitió identificar los cuatro paquetes ICMP
descartados por el firewall y verificar su registro en el perfil
público del endpoint.

[Consultar auditoría, remediación y evidencias técnicas](docs/03-hardening-firewall.md)

## Documentación

- [Alcance y criterios de riesgo](docs/01-alcance.md) · [Inventario de 9 activos](grc/Inventario-CID.xlsx) · [Matriz de 8 escenarios](grc/Matriz-riesgos-FIN-PC01.xlsx)
- [Configuración, consultas de PowerShell y evidencias](docs/02-infraestructura.md)

## Alcance de los resultados

Trabajé con una empresa ficticia y una sola VM. Las cifras describen muestras obtenidas durante el despliegue. Conservé una instantánea para repetir las pruebas. El endurecimiento con CIS, la integración de Sysmon y la validación de detecciones quedan fuera de los resultados de esta fase.
