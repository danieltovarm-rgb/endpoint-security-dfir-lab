# Alcance y evaluación inicial de riesgos

[Inicio](../README.md) · [Evidencia técnica](02-infraestructura.md)

## Decisión que debe tomar Finanzas

En el escenario simulado de Andes Financial Services, una empresa de 150 empleados, evalué qué medidas priorizar en FIN-PC01 para proteger documentos financieros y conservar evidencia ante un incidente. El piloto cubre una estación Windows y cuentas locales. Excluye infraestructura productiva, información personal real y pruebas sobre terceros.

## Inventario y valoración

En el [inventario](../grc/Inventario-CID.xlsx) separé el equipo, el sistema operativo, la información financiera, los datos de clientes, las identidades, los registros, la protección del endpoint y las copias de seguridad. El inventario incluye activos previstos en el escenario. La cuenta de trabajo finanzas01 y los respaldos requieren validación técnica.

Valoré el impacto de una divulgación, alteración o interrupción en las dimensiones de confidencialidad, integridad y disponibilidad (CID). Usé una escala interna de 1 a 3, desde afectación menor hasta grave.

| Combinación | Criticidad |
|---|---|
| Dos o tres dimensiones en 3 | Muy alta |
| Una dimensión en 3 | Alta |
| Sin valores de 3 y al menos dos de 2 | Media |
| Un único 2 y el resto en 1 | Baja |
| Todo en 1 | Muy baja |

La propuesta revisada dejó seis activos con criticidad muy alta y tres con criticidad alta. Por ejemplo, una copia de los documentos financieros conserva su sensibilidad. El cifrado influye en la exposición al riesgo.

## Evaluación a 12 meses

En la [matriz](../grc/Matriz-riesgos-FIN-PC01.xlsx) estimé probabilidad e impacto de 1 a 5. Su producto define una prioridad interna. De 1 a 5 es baja, de 6 a 10 moderada, de 11 a 16 alta y de 17 a 25 crítica. Consideré los controles existentes. Los resultados son estimaciones cualitativas del escenario.

Siete escenarios quedaron en 12 y la respuesta tardía en 16. Esta última estimación supone que una demora es probable si ocurre un incidente que exige coordinación. La frecuencia anual de esos incidentes sigue sin medirse. Para resolver los empates prioricé pruebas que aportaran evidencia para varios riesgos.

| Riesgos | Decisión de evaluación |
|---|---|
| RSK-001 y 007 · privilegios y documentos | Revisar administradores y después validar permisos efectivos con dos perfiles de usuario. |
| RSK-002 · software malicioso | Comprobar protección activa y vigencia de firmas por separado. |
| RSK-003 y 004 · scripts y detección | Medir visibilidad de procesos antes de introducir nuevas fuentes. |
| RSK-005 · pérdida de evidencias | Medir el intervalo disponible y evaluar la rotación durante actividad normal. |
| RSK-006 · configuración | Comparar las políticas efectivas con una línea base seleccionada para el puesto. |
| RSK-008 · respuesta | Definir un plazo de escalamiento y medirlo en un ejercicio. |

Usé [NIST CSF 2.0](https://doi.org/10.6028/NIST.CSWP.29) para organizar resultados y el Anexo A de [ISO/IEC 27001:2022](https://www.iso.org/standard/27001) para referenciar controles. Las escalas pertenecen al piloto. El alcance no permite declarar conformidad ni cuantificar una reducción anual del riesgo residual.
