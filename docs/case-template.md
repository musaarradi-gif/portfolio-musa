# Plantilla editorial para un caso de éxito

- Título descriptivo y sector (anónimo si procede).
- Estado: resultado verificado / resultado preliminar / proyecto en curso.
- Reto, línea base, alcance, fechas.
- Estrategia y acciones implementadas: distinguir propuestas pendientes.
- Participación personal y del equipo.
- Métricas: fuente, unidad, periodos comparables, valores absolutos, variación y limitaciones.
- Evidencias: capturas autorizadas y anonimizadas o gráficos propios claramente etiquetados. No presentar reconstrucciones como capturas.
- Verificar permiso de publicación de **todos** los datos, incluso anonimizados; nunca incluir información de uso interno en este repositorio público.
- Generar la página HTML desde el patrón de casos existente; enlazar desde casos-de-exito.html y añadir URL al sitemap.
- Validar enlaces, responsive, canonical, texto alternativo y privacidad.

## Capturas de resultados

Las fichas de agencia incluyen un marcador HTML `<!-- case-evidence -->` en la sección de medición. Al disponer de una evidencia apta para publicación, insertar en ese punto un elemento `figure.case-evidence` por imagen, con un `img` enlazado al archivo a tamaño completo y un `figcaption`. Usar dimensiones reales, alt descriptivo y carga diferida. Guardar solo la versión pública en `assets/casos/<slug>/`. El bloque permanece invisible mientras no haya material.

- Para servicios jurídicos, comparar el grupo de páginas y la landing comercial por separado.
- Para ecommerce, comparar clics y CTR de la categoría y comprobar el peso de la consulta principal.
- Para salud, documentar la evolución desde la fecha de publicación de la URL.
- Para seguros, distinguir las dos piezas y sus respectivas fechas de alta.
- Indicar fuente, intervalo, alcance y cifras absolutas. Cambiar el encabezado a «Resultados observados» cuando corresponda y separar el plan de medición del resultado real. GA4 solo aporta evidencia de comportamiento o negocio si se valida la atribución y la configuración.
