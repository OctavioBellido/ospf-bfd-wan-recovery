# Recuperación por bloques · análisis inferencial posterior

Análisis exploratorio añadido después de la campaña, sin cambios al protocolo ni a los intervalos bootstrap originales. Variable recovery_ms, con diferencias X menos Y. Un valor positivo favorece a Y. El contraste de mayor interés es B–C, que mantiene OSPF en 2/8 s y añade BFD.

| Falla | X–Y | Pares | Δ mediano (ms) | + / − | W | p bilateral | Holm | p signos | Holm signos |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| silent | A-B | 10 | 27640.8910 | 10 / 0 | 0 | 0.00195312 | 0.01171875 | 0.00195312 | 0.01171875 |
| silent | B-C | 10 | 5956.6660 | 10 / 0 | 0 | 0.00195312 | 0.01171875 | 0.00195312 | 0.01171875 |
| silent | A-C | 10 | 33760.2885 | 10 / 0 | 0 | 0.00195312 | 0.01171875 | 0.00195312 | 0.01171875 |
| carrier | A-B | 10 | 6.1415 | 7 / 3 | 16 | 0.27539062 | 0.82617188 | 0.34375000 | 1.00000000 |
| carrier | B-C | 10 | -3.6355 | 4 / 6 | 21 | 0.55664062 | 1.00000000 | 0.75390625 | 1.00000000 |
| carrier | A-C | 10 | 3.1730 | 5 / 5 | 24 | 0.76953125 | 1.00000000 | 1.00000000 | 1.00000000 |

## Método y lectura

Se emparejó por bloque dentro de cada falla. silent indica descarte sin pérdida de portadora y carrier indica pérdida de portadora. Se usó la precisión publicada del CSV en microsegundos enteros. Wilcoxon descarta diferencias exactamente nulas y asigna el rango medio a valores absolutos empatados. En estos datos hubo 0 ceros y 0 repeticiones de magnitudes. W es el menor de los dos rangos sumados por signo.

El valor p bilateral es la proporción de las 2ⁿ inversiones de signo con W menor o igual al observado. Se verificó con SciPy cuando no hubo empates. La prueba de signos usa una binomial bilateral exacta de parámetro 0,5 sobre las diferencias no nulas. Para cada método se aplicó Holm por separado a una familia de seis contrastes, que incluye ambos tipos de falla. La familia de signos es una comprobación de sensibilidad. Se usa 0,05 como umbral exploratorio.

Se supone independencia entre bloques y simetría de las diferencias bajo la hipótesis nula de Wilcoxon. Signos evita el supuesto de simetría, a costa de descartar magnitudes. Los tratamientos comparten una sola máquina. Diez bloques no permiten evaluar bien la simetría ni extrapolar a otras plataformas. La resolución de las sondas de 25 ms limita la interpretación de diferencias pequeñas. Un resultado sin significación no establece equivalencia.

Con falla silenciosa, los diez bloques favorecen a C frente a B. Los tres contrastes silenciosos conservan evidencia tras Holm. En carrier ningún contraste supera el umbral ajustado. Los intervalos bootstrap originales son puntuales, sin ajuste simultáneo, y se conservan en el directorio de resultados del estudio.

Matriz SHA-256 84031040968894337b8bc43862ea3f9c63e68f00419a080dcf19012627e21c99

[Wilcoxon en SciPy](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.wilcoxon.html) · [Holm](https://www.statsmodels.org/stable/generated/statsmodels.stats.multitest.multipletests.html)
