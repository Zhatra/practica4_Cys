# PRÁCTICA 04 - CROSS-SITE SCRIPTING (XSS)
## Resumen de Entregables

---

## 📁 ARCHIVOS 

### 1. Documentación Principal
- **`REPORTE_PRACTICA04_XSS.md`** - Reporte completo con todas las secciones requeridas:
  - Recopilación
  - Análisis
  - Explotación
  - Post-explotación
  - Alcance
  - Respuestas a preguntas
  - Conclusiones
  - Referencias en formato APA

### 2. Código Seguro
- **`reflectedXxs_secure.php`** - Versión corregida del archivo vulnerable
  - Implementa htmlspecialchars()
  - Content Security Policy
  - Validación de input
  - Comentarios explicativos

- **`storeXss_secure.php`** - Versión corregida del archivo vulnerable
  - Prepared statements para SQL
  - CSRF protection
  - HttpOnly cookies
  - Sanitización completa

### 3. Soluciones de Ejercicios
- **`respuestas.txt`** - Todos los payloads XSS con explicaciones detalladas
  - 9 ejercicios resueltos
  - Scripts maliciosos
  - URLs completas
  - Explicación técnica de cada uno
  - 2 propuestas adicionales de explotación

### 4. Respuestas a Preguntas
- **`respuestas_preguntas.txt`** - Respuestas completas a las 10 preguntas:
  1. Frecuencia de vulnerabilidades XSS
  2. XSS vs CSRF
  3. XSS vs SQL Injection
  4. Funcionamiento de CSRF
  5. Impacto de CSRF
  6. Qué es CORS
  7. Funcionamiento de XXE
  8. Qué es SSRF
  9. Tres ataques famosos (Samy Worm, Twitter, British Airways)
  10. Métodos preventivos e implementación

### 5. Código Fuente Original
- **`Explotaci-n-de-Vulnerabilidades-Cross-Site-Scripting/`** - Repositorio clonado
  - reflectedXxs.php (vulnerable)
  - storeXss.php (vulnerable)
  - style.css

---

## 🚀 PARA COMPLETAR LA PRÁCTICA

### Paso 1: Instalar Dependencias

#### Opción A: XAMPP (Recomendado para Windows/Mac)
```bash
# Descargar de: https://www.apachefriends.org/download.html
# Instalar siguiendo el wizard
# Iniciar Apache y MySQL desde el panel de control
```

#### Opción B: Instalación Manual (Linux/Kali)
```bash
# Instalar MariaDB
sudo apt update
sudo apt install mariadb-server mariadb-client

# Instalar PHP y Apache
sudo apt install apache2 php php-mysql

# Iniciar servicios
sudo systemctl start apache2
sudo systemctl start mariadb
```

### Paso 2: Configurar Base de Datos

```bash
# Conectar a MySQL
mysql -u root -p

# Ejecutar los siguientes comandos
```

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

-- Verificar
SHOW TABLES;
```

### Paso 3: Copiar Archivos

```bash
# Copiar archivos vulnerables a htdocs (XAMPP) o /var/www/html (Apache)

# Para XAMPP:
sudo cp -r Explotaci-n-de-Vulnerabilidades-Cross-Site-Scripting/Proyecto03 /opt/lampp/htdocs/

# Para Apache estándar:
sudo cp -r Explotaci-n-de-Vulnerabilidades-Cross-Site-Scripting/Proyecto03 /var/www/html/

# Dar permisos
sudo chmod -R 755 /opt/lampp/htdocs/Proyecto03  # O /var/www/html/Proyecto03
```

### Paso 4: Modificar Conexión a Base de Datos

Editar `storeXss.php` (líneas 16-19):
```php
$servername = "127.0.0.1";
$database = "storexss";
$username = "ximena";      // Cambiar si usaste otro usuario
$password = "12345";       // Cambiar si usaste otra contraseña
```

### Paso 5: Probar la Práctica

#### Verificar que funciona:
```bash
# Abrir navegador y visitar:
http://localhost/Proyecto03/reflectedXxs.php
http://localhost/Proyecto03/storeXss.php
```

#### Probar XSS Reflejado:
```
http://localhost/Proyecto03/reflectedXxs.php?search=<script>alert('XSS')</script>
```

#### Probar XSS Almacenado:
1. Ir a http://localhost/Proyecto03/storeXss.php
2. En el formulario de comentarios, pegar:
   ```html
   <script>alert('XSS Almacenado')</script>
   ```
3. Submit
4. Recargar página - debe aparecer alerta

### Paso 6: Probar Versiones Seguras

```bash
# Copiar archivos seguros
sudo cp reflectedXxs_secure.php /opt/lampp/htdocs/Proyecto03/
sudo cp storeXss_secure.php /opt/lampp/htdocs/Proyecto03/
```

Visitar:
- http://localhost/Proyecto03/reflectedXxs_secure.php
- http://localhost/Proyecto03/storeXss_secure.php

Intentar los mismos payloads - ahora deben ser bloqueados.

---
