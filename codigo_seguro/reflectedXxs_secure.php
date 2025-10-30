<!DOCTYPE html>
<html>
<title> Reflected XXS - SECURE VERSION </title>
<head>
  <link rel="stylesheet" href="style.css">
  <!-- Content Security Policy para prevenir XSS -->
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';">
</head>

<body>
  <h1> XXS Crossscripting - Versión Segura </h1>
  <div style="background:#d4edda;border:1px solid #c3e6cb;padding:10px;margin:10px 0;border-radius:5px;">
    <strong>Nota de Seguridad:</strong> Esta es la versión segura del código. Se han implementado las siguientes medidas:
    <ul>
      <li>Sanitización de todas las entradas con htmlspecialchars()</li>
      <li>Validación de datos de entrada</li>
      <li>Content Security Policy (CSP) headers</li>
      <li>Codificación adecuada de caracteres</li>
    </ul>
  </div>

  <p>Cross Site Scripting (XSS) es una vulnerabilidad de seguridad que permite a atacantes maliciosos inyectar su propio código malicioso en el sitio web legítimo de víctimas desprevenidas. Esto se puede utilizar para aprovechar las vulnerabilidades del lado de la víctima y causar consecuencias importantes.</p>
  <p> Permite que un atacante se haga pasar por el usuario afectado, realice cualquier acción que el usuario sea capaz de hacer y obtenga acceso a cualquier información del usuario. Si el usuario afectado tiene acceso privilegiado a la aplicación, el atacante podría obtener el control total sobre toda la funcionalidad y los datos de la aplicación.</p>

  <h3> Clasificación de ataques XXS </h3>
  <p> Existen varios tipo de ataques, dependiendo de donde viene el codigo malicioso. Los principales son:
    <i>Reflected XSS, </i>
    <i>Stored XSS</i> y
    <i>DOM XSS</i>
  </p>

  <h2> Reflected XSS - Versión Segura </h2>

  En este cuadro de texto puedes buscar cualquier palabra que se te ocurra. Esta es la versión SEGURA que previene ataques XSS.<br><br>

  <table align="center">
    <tr><td>
      <form class="search-example" action="reflectedXxs_secure.php" method="get">
        <input type="text" placeholder="search..." name="search" maxlength="100">
        <button type="submit"><i class="search"></i></button>
      </form>
    </td></tr>
  </table>

  <?php
  // CORRECCIÓN 1: Usar htmlspecialchars() para escapar caracteres especiales
  // CORRECCIÓN 2: Validar que el parámetro existe antes de usarlo
  // CORRECCIÓN 3: Limitar la longitud de la entrada
  if(isset($_GET["search"]))
  {
    // Sanitizar la entrada del usuario
    $search_term = $_GET["search"];

    // Validar longitud
    if(strlen($search_term) > 100) {
      echo "<br><br><div style='color:red;'>Error: Búsqueda demasiado larga</div>";
    } else {
      // htmlspecialchars convierte caracteres especiales en entidades HTML
      // Esto previene que se ejecute código JavaScript o HTML
      $safe_search = htmlspecialchars($search_term, ENT_QUOTES, 'UTF-8');
      echo "<br><br><i>No se encontraron resultados a la búsqueda: </i>" . $safe_search;

      // INFORMACIÓN DE DEBUGGING (solo para demostración educativa)
      echo "<br><br><div style='background:#fff3cd;padding:10px;margin:10px 0;border-radius:5px;'>";
      echo "<strong>Información de Seguridad:</strong><br>";
      echo "Entrada original: <code>" . $safe_search . "</code><br>";
      echo "Longitud: " . strlen($search_term) . " caracteres<br>";
      echo "La entrada fue sanitizada usando htmlspecialchars()";
      echo "</div>";
    }
  }
  ?>
  <br><br>

  <h3>Explicación de las Correcciones</h3>
  <div style="background:#f8f9fa;padding:15px;border-left:4px solid #0b7dda;margin:15px 0;">
    <h4>1. Uso de htmlspecialchars()</h4>
    <p>La función <code>htmlspecialchars()</code> convierte caracteres especiales en entidades HTML:</p>
    <ul>
      <li><code>&lt;</code> se convierte en <code>&amp;lt;</code></li>
      <li><code>&gt;</code> se convierte en <code>&amp;gt;</code></li>
      <li><code>&quot;</code> se convierte en <code>&amp;quot;</code></li>
      <li><code>&apos;</code> se convierte en <code>&amp;#039;</code></li>
      <li><code>&amp;</code> se convierte en <code>&amp;amp;</code></li>
    </ul>
    <p>Esto previene que el navegador interprete el input como código ejecutable.</p>

    <h4>2. Parámetros de htmlspecialchars()</h4>
    <ul>
      <li><code>ENT_QUOTES</code>: Convierte comillas simples y dobles</li>
      <li><code>'UTF-8'</code>: Especifica la codificación de caracteres</li>
    </ul>

    <h4>3. Validación de Entrada</h4>
    <p>Siempre validar:</p>
    <ul>
      <li>Longitud máxima de entrada</li>
      <li>Tipo de datos esperado</li>
      <li>Caracteres permitidos</li>
    </ul>

    <h4>4. Content Security Policy (CSP)</h4>
    <p>El header CSP en la sección <code>&lt;head&gt;</code> previene la ejecución de scripts inline no autorizados.</p>
  </div>

  <h3>Comparación: Código Vulnerable vs. Seguro</h3>
  <table style="width:100%;border-collapse:collapse;margin:20px 0;">
    <tr style="background:#f8f9fa;">
      <th style="border:1px solid #ddd;padding:10px;text-align:left;">Código Vulnerable</th>
      <th style="border:1px solid #ddd;padding:10px;text-align:left;">Código Seguro</th>
    </tr>
    <tr>
      <td style="border:1px solid #ddd;padding:10px;vertical-align:top;">
        <code style="color:red;">
          echo "Búsqueda: ".$_GET["search"];
        </code>
      </td>
      <td style="border:1px solid #ddd;padding:10px;vertical-align:top;">
        <code style="color:green;">
          $safe = htmlspecialchars($_GET["search"], ENT_QUOTES, 'UTF-8');<br>
          echo "Búsqueda: ".$safe;
        </code>
      </td>
    </tr>
  </table>

  <h3>Pruebas de Seguridad</h3>
  <p>Intenta los siguientes payloads para verificar que están bloqueados:</p>
  <ul>
    <li><code>&lt;script&gt;alert('XSS')&lt;/script&gt;</code></li>
    <li><code>&lt;img src=x onerror=alert('XSS')&gt;</code></li>
    <li><code>&lt;svg onload=alert('XSS')&gt;</code></li>
    <li><code>&lt;iframe src=javascript:alert('XSS')&gt;</code></li>
  </ul>
  <p>En la versión segura, estos payloads se mostrarán como texto plano en lugar de ejecutarse.</p>

  <div style="text-align: right;"><a href="storeXss_secure.php">
    <button style="text-align: right; background: #0b7dda; color: white; padding: 10px 20px; border: none; cursor: pointer;"><big>Siguiente (Stored XSS Seguro)</big></button>
  </a></div>

</body>
</html>
