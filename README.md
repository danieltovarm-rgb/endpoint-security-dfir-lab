# Seguridad de endpoints Windows e investigación de eventos

**FIN-PC01 · Laboratorio de Finanzas · Etapas 1 a 5 · 30 de diciembre de 2026**

Laboratorio de seguridad de endpoints Windows, gestión de riesgos,
hardening, ingeniería de detección y análisis forense digital,
orientado a la aplicación de NIST CSF 2.0, ISO/IEC 27001,
CIS Benchmarks y MITRE ATT&CK.

El proyecto simula la protección de una estación de trabajo del
departamento de Finanzas de una organización ficticia, desde la
identificación de riesgos hasta la implementación y validación
técnica de controles de seguridad.

## Resultados principales

### Evaluación inicial e investigación de eventos

En una estación virtual de Windows 11 Enterprise investigué por qué
**4 910 de 5 000 eventos de seguridad** correspondían a cambios de
auditoría. También corregí las firmas desactualizadas de Microsoft
Defender y evalué las capacidades de registro disponibles antes de
instalar Sysmon.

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

### Auditoría y endurecimiento de políticas de autenticación

Desarrollé dos herramientas en PowerShell para evaluar políticas
locales de autenticación y comparar automáticamente los resultados
de distintas auditorías.

Evalué las secciones 1.1 y 1.2 del CIS Microsoft Windows 11
Stand-alone Benchmark v5.0.1 e implementé medidas correctivas
mediante directivas locales.

| Indicador | Inicial | Intermedio | Final |
|---|---:|---:|---:|
| Controles conformes | 3/11 | 8/11 | 11/11 |
| Incumplimientos | 8 | 3 | 0 |
| Cumplimiento | 27,27 % | 72,73 % | 100 % |
| Errores de evaluación | 0 | 0 | 0 |

La comparación automatizada permitió identificar ocho controles
remediados y ninguna regresión entre las evaluaciones.

Adicionalmente, identifiqué una excepción de expiración de
contraseña en la cuenta administrativa mediante la revisión
de sus atributos individuales.

[Consultar metodología, remediación y evidencias](docs/04-autenticacion.md)

### Gestión de identidades y validación de permisos NTFS

Las cuatro cuentas pertenecían a los grupos previstos, pero la carpeta de nóminas heredaba permisos de modificación para usuarios autenticados. Corregí la herencia y configuré el acceso a cuatro directorios por rol con PowerShell.

| Prueba | Resultado |
|---|---|
| Acceso a archivos con cuatro identidades | 64/64 operaciones coincidieron con la matriz. Windows permitió 16 y denegó 48. |
| Ascenso de EMP-001 | 8/8 comprobaciones de apertura. Perdió escritura en Informes y la obtuvo en Aprobaciones. |
| Baja de EMP-002 | Cuenta deshabilitada y sin rol financiero. EMP-001 quedó como único supervisor. |

![Resultados de las pruebas NTFS por empleado](screenshots/47-iam-functional-validation-summary.png)

[Consultar la matriz de permisos, los scripts y las evidencias de alta, cambio y baja](docs/05-iam-rbac-ntfs.md)

## Tecnologías y herramientas utilizadas

| Área | Tecnologías |
|---|---|
| Virtualización | Oracle VirtualBox |
| Sistemas operativos | Windows 11 Enterprise, Kali Linux |
| Automatización | PowerShell 5.1 |
| Protección de endpoints | Microsoft Defender Antivirus, Windows Firewall |
| Administración de seguridad | Local Group Policy, Windows Registry |
| Investigación de eventos | Windows Event Logs, Get-WinEvent |
| Gestión de riesgos | Matriz de riesgos, inventario de activos, valoración CID |
| Marcos y referencias | NIST CSF 2.0, ISO/IEC 27001:2022, CIS Benchmarks |

## Documentación

### Gobierno y gestión de riesgos

- [Alcance y criterios de riesgo](docs/01-alcance.md)
- [Inventario de 9 activos](grc/Inventario-CID.xlsx)
- [Matriz de 8 escenarios de riesgo](grc/Matriz-riesgos-FIN-PC01.xlsx)

### Implementación y validación técnica

- [Configuración inicial, consultas de PowerShell e investigación de eventos](docs/02-infraestructura.md)
- [Auditoría, hardening y validación de Windows Firewall](docs/03-hardening-firewall.md)
- [Auditoría y hardening de políticas de autenticación](docs/04-autenticacion.md)
- [Gestión de identidades, RBAC y validación de permisos NTFS](docs/05-iam-rbac-ntfs.md)

### Código y evidencias

- [Scripts de auditoría en PowerShell](scripts/)
- [Reportes de auditoría en CSV](reports/)
- [Capturas y evidencias técnicas](screenshots/)

## Alcance y limitaciones

El laboratorio utiliza una organización ficticia y una estación
de trabajo Windows como activo principal, acompañada de una máquina
virtual Kali Linux para las pruebas de conectividad y validación
de controles.

Los porcentajes de cumplimiento corresponden exclusivamente a los
controles evaluados. El proyecto no constituye una certificación de
cumplimiento integral de CIS Benchmarks ni de ISO/IEC 27001.

Las pruebas funcionales del firewall se realizaron sobre el perfil
público. El registro de paquetes descartados del perfil de dominio
permanece pendiente en la evaluación operativa.

El proyecto continúa en desarrollo. Las etapas posteriores
contemplarán la gestión de identidades y accesos, la ampliación
de la telemetría, la ingeniería de detección y la investigación
forense digital.
