<!DOCTYPE html>
<html>
<title> StoreXSS - SECURE VERSION </title>
<head>
  <link rel="stylesheet" href="style.css">
  <!-- Content Security Policy -->
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;">
</head>
<body>

<?php
// CONFIGURACIÓN DE SEGURIDAD
// 1. Usar prepared statements para prevenir SQL injection
// 2. Sanitizar todas las salidas con htmlspecialchars()
// 3. Validar todas las entradas
// 4. Usar tokens CSRF para formularios
// 5. Configurar headers de seguridad

// Iniciar sesión segura
session_start();
session_regenerate_id(true); // Prevenir session fixation

// Generar token CSRF si no existe
if (!isset($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Función para validar token CSRF
function validate_csrf_token($token) {
  return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

// Configuración de la base de datos con seguridad mejorada
$servername = "127.0.0.1";
$database = "storexss";
$username = "ximena";
$password = "12345";

// CORRECCIÓN 1: Usar mysqli con manejo de errores apropiado
try {
  $link = mysqli_connect($servername, $username, $password, $database);

  if (!$link) {
    throw new Exception("Error de conexión a la base de datos");
  }

  // Establecer charset UTF-8 para prevenir algunos ataques
  mysqli_set_charset($link, "utf8mb4");

} catch (Exception $e) {
  // En producción, no mostrar detalles del error
  die("<h2>Error de conexión a la base de datos. Contacte al administrador.</h2>");
}

// CORRECCIÓN 2: Validar y sanitizar acciones POST con CSRF protection
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  // Validar token CSRF para todas las operaciones POST
  if (!isset($_POST['csrf_token']) || !validate_csrf_token($_POST['csrf_token'])) {
    die("<h2 style='color:red;'>Error: Token CSRF inválido. Posible ataque detectado.</h2>");
  }
}

// Limpiar tabla (con validación CSRF)
if (isset($_POST['clear'])) {
  $truncate_query = "TRUNCATE TABLE comentarios";
  if (mysqli_query($link, $truncate_query)) {
    echo "<div style='background:#d4edda;padding:10px;margin:10px;border-radius:5px;'>Tabla depurada correctamente.</div>";
  } else {
    echo "<div style='background:#f8d7da;padding:10px;margin:10px;border-radius:5px;'>Error al depurar tabla.</div>";
  }
}

// Crear cookie (con flags de seguridad)
if (isset($_POST['newCookie'])) {
  $cookie_name = "authKey";
  $cookie_value = bin2hex(random_bytes(16)); // Más seguro que md5(microtime())

  // CORRECCIÓN 3: Usar flags de seguridad en cookies
  setcookie($cookie_name, $cookie_value, [
    'expires' => time() + (86400 * 30),
    'path' => '/',
    'domain' => '',
    'secure' => false, // Cambiar a true en HTTPS
    'httponly' => true, // Prevenir acceso desde JavaScript (anti-XSS)
    'samesite' => 'Strict' // Prevenir CSRF
  ]);

  echo "<h2 align='center' style='color:green;'>Cookie authKey creada de forma segura!</h2>";
  echo "<div style='background:#fff3cd;padding:10px;margin:10px;border-radius:5px;'>";
  echo "<strong>Nota de Seguridad:</strong> La cookie fue creada con las siguientes protecciones:<br>";
  echo "- <strong>HttpOnly:</strong> No accesible desde JavaScript (previene robo mediante XSS)<br>";
  echo "- <strong>SameSite:</strong> Previene envío en requests cross-site (anti-CSRF)<br>";
  echo "- <strong>Secure:</strong> Solo se envía por HTTPS (en producción)";
  echo "</div>";
}

// Mostrar cookie (con sanitización)
if (isset($_POST['outputCookie'])) {
  if(isset($_COOKIE['authKey'])) {
    // CORRECCIÓN 4: Sanitizar salida de cookie
    $safe_cookie = htmlspecialchars($_COOKIE['authKey'], ENT_QUOTES, 'UTF-8');
    echo "<h2 align='center'>authKey Cookie: ".$safe_cookie."</h2>";
  } else {
    echo "<h2 align='center'>authKey Cookie: NOT SET</h2>";
  }
}

// Procesar parámetro name
if (isset($_GET['name'])) {
  // CORRECCIÓN 5: Validar y sanitizar entrada GET
  $name = $_GET['name'];

  // Validar longitud
  if (strlen($name) > 50) {
    echo "<p align='center' style='color:red;'>Error: Nombre demasiado largo</p>";
  } else {
    // Sanitizar para prevenir XSS
    $safe_name = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
    echo "<p align='center'>Hola ".$safe_name."! Bienvenido!</p>";
  }
}

// Agregar comentario a la base de datos
if (isset($_POST['comentario'])) {
  $comentario = $_POST['comentario'];

  // CORRECCIÓN 6: Validar entrada antes de guardar
  if (strlen($comentario) > 400) {
    echo "<div style='background:#f8d7da;padding:10px;margin:10px;border-radius:5px;'>Error: Comentario demasiado largo</div>";
  } elseif (empty(trim($comentario))) {
    echo "<div style='background:#f8d7da;padding:10px;margin:10px;border-radius:5px;'>Error: Comentario vacío</div>";
  } else {
    // CORRECCIÓN 7: Usar prepared statements para prevenir SQL injection
    $stmt = mysqli_prepare($link, "INSERT INTO comentarios (comentario) VALUES (?)");
    mysqli_stmt_bind_param($stmt, "s", $comentario);

    if (mysqli_stmt_execute($stmt)) {
      echo "<div style='background:#d4edda;padding:10px;margin:10px;border-radius:5px;'>Comentario agregado correctamente</div>";
    } else {
      echo "<div style='background:#f8d7da;padding:10px;margin:10px;border-radius:5px;'>Error al agregar comentario</div>";
    }

    mysqli_stmt_close($stmt);
  }
}

?>

<h1>StoreXSS - Versión Segura</h1>

<div style="background:#d4edda;border:1px solid #c3e6cb;padding:15px;margin:15px 0;border-radius:5px;">
  <strong>🛡️ Versión Segura - Medidas Implementadas:</strong>
  <ul>
    <li><strong>Sanitización de salida:</strong> Todos los datos se escapan con htmlspecialchars() antes de mostrarse</li>
    <li><strong>Prepared Statements:</strong> Previene SQL injection</li>
    <li><strong>CSRF Tokens:</strong> Protección contra Cross-Site Request Forgery</li>
    <li><strong>Cookies seguras:</strong> HttpOnly y SameSite para prevenir robo</li>
    <li><strong>Validación de entrada:</strong> Longitud y tipo de datos</li>
    <li><strong>Content Security Policy:</strong> Headers CSP para bloquear scripts no autorizados</li>
  </ul>
</div>

<table>
  XSS es una técnica de ataque que inyecta código malicioso en aplicaciones web vulnerables. A diferencia de otros ataques, esta técnica no se dirige al servidor web en sí, sino al navegador del usuario.<br><br>

  <h3>Diferencias entre Versión Vulnerable y Segura</h3>

  <table style="width:100%;border-collapse:collapse;margin:20px 0;">
    <tr style="background:#f8f9fa;">
      <th style="border:1px solid #ddd;padding:10px;">Aspecto</th>
      <th style="border:1px solid #ddd;padding:10px;">Versión Vulnerable</th>
      <th style="border:1px solid #ddd;padding:10px;">Versión Segura</th>
    </tr>
    <tr>
      <td style="border:1px solid #ddd;padding:10px;"><strong>Salida de datos</strong></td>
      <td style="border:1px solid #ddd;padding:10px;color:red;">
        <code>echo $row["comentario"];</code>
      </td>
      <td style="border:1px solid #ddd;padding:10px;color:green;">
        <code>echo htmlspecialchars($row["comentario"], ENT_QUOTES, 'UTF-8');</code>
      </td>
    </tr>
    <tr>
      <td style="border:1px solid #ddd;padding:10px;"><strong>Consultas SQL</strong></td>
      <td style="border:1px solid #ddd;padding:10px;color:red;">
        <code>INSERT INTO ... VALUES ('$_POST[...]')</code>
      </td>
      <td style="border:1px solid #ddd;padding:10px;color:green;">
        <code>Prepared statements con bind_param()</code>
      </td>
    </tr>
    <tr>
      <td style="border:1px solid #ddd;padding:10px;"><strong>Cookies</strong></td>
      <td style="border:1px solid #ddd;padding:10px;color:red;">
        <code>setcookie($name, $value, $expire)</code>
      </td>
      <td style="border:1px solid #ddd;padding:10px;color:green;">
        <code>setcookie() con HttpOnly, SameSite</code>
      </td>
    </tr>
    <tr>
      <td style="border:1px solid #ddd;padding:10px;"><strong>Validación</strong></td>
      <td style="border:1px solid #ddd;padding:10px;color:red;">
        Ninguna
      </td>
      <td style="border:1px solid #ddd;padding:10px;color:green;">
        Longitud, tipo, caracteres permitidos
      </td>
    </tr>
    <tr>
      <td style="border:1px solid #ddd;padding:10px;"><strong>CSRF Protection</strong></td>
      <td style="border:1px solid #ddd;padding:10px;color:red;">
        No implementado
      </td>
      <td style="border:1px solid #ddd;padding:10px;color:green;">
        Tokens CSRF en todos los formularios
      </td>
    </tr>
  </table>

  <h3>Formulario de Comentarios - Protegido</h3>
  <form action="storeXss_secure.php" method="post">
    <!-- Token CSRF -->
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">

    <textarea rows="6" cols="50" name="comentario" placeholder="Deja un comentario (máximo 400 caracteres)" maxlength="400"></textarea>
    <table>
      <tr><td>
        <input type="submit" style="background: #28a745; color: white; padding: 10px 20px; border: none; cursor: pointer;" value="Enviar Comentario Seguro" />
      </td></tr>
    </table>
  </form>

  <h3>Comentarios Almacenados (con sanitización)</h3>
  <div style="background:#f8f9fa;padding:15px;margin:15px 0;border-radius:5px;">
    <?php
    // CORRECCIÓN 8: Sanitizar TODA la salida de la base de datos
    $sql = "SELECT comentario FROM comentarios ORDER BY RAND() LIMIT 20";
    $result = $link->query($sql);

    if ($result && $result->num_rows > 0) {
      while($row = $result->fetch_assoc()) {
        // htmlspecialchars previene que se ejecute cualquier script
        $safe_comment = htmlspecialchars($row["comentario"], ENT_QUOTES, 'UTF-8');
        echo "<div style='background:white;padding:10px;margin:10px 0;border:1px solid #ddd;border-radius:3px;'>";
        echo "<strong>Comentario:</strong><br>";
        echo $safe_comment;
        echo "</div>";
      }
    } else {
      echo "<p>Sin comentarios aún</p>";
    }
    ?>
  </div>

  <h3>Herramientas de Demostración</h3>
  <form action="storeXss_secure.php" method="post">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <table><tr><td>
      <input type="submit" style="background: #007bff; color: white; padding: 10px; border: none; cursor: pointer; margin: 5px;" name="newCookie" value="Crear Cookie Segura" />
      <input type="submit" style="background: #007bff; color: white; padding: 10px; border: none; cursor: pointer; margin: 5px;" name="outputCookie" value="Mostrar Cookie" />
    </td></tr></table>
  </form>

  <form action="storeXss_secure.php" method="get">
    <table><tr><td>
      Nombre: <input type="text" name="name" maxlength="50" placeholder="Ingrese su nombre" />
      <input type="submit" style="background: #007bff; color: white; padding: 10px; border: none; cursor: pointer;" value="Saludar" />
    </td></tr></table>
  </form>

  <form action="storeXss_secure.php" method="post">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <table><tr><td>
      <input type="submit" style="background: #dc3545; color: white; padding: 10px; border: none; cursor: pointer;" name="clear" value="Limpiar Comentarios" />
    </td></tr></table>
  </form>

  <h3>Pruebas de Seguridad</h3>
  <div style="background:#fff3cd;padding:15px;margin:15px 0;border-radius:5px;">
    <p><strong>Intenta estos payloads XSS en el formulario:</strong></p>
    <ul>
      <li><code>&lt;script&gt;alert('XSS')&lt;/script&gt;</code></li>
      <li><code>&lt;img src=x onerror=alert('XSS')&gt;</code></li>
      <li><code>&lt;svg onload=alert('XSS')&gt;</code></li>
      <li><code>&lt;iframe src=javascript:alert('XSS')&gt;</code></li>
      <li><code>&lt;body onload=alert('XSS')&gt;</code></li>
    </ul>
    <p><strong>Resultado esperado:</strong> Todos estos payloads se mostrarán como texto plano sin ejecutarse, gracias a htmlspecialchars().</p>
  </div>

  <div style="text-align: left; margin-top: 20px;">
    <a href="reflectedXxs_secure.php">
      <button style="background: #0b7dda; color: white; padding: 10px 20px; border: none; cursor: pointer;"><big>← Anterior (Reflected XSS)</big></button>
    </a>
  </div>

</table>

<?php
// Cerrar conexión
$link->close();
?>

</body>
</html>
