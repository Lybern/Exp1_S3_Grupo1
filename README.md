# Minimarket Plus - Backend Seguro con Spring Security y JWT

## Descripción

Minimarket Plus es una aplicación backend desarrollada con Spring Boot para la gestión de productos, inventario, ventas, categorías, usuarios y carritos de compra.

El sistema incorpora mecanismos de seguridad basados en Spring Security y JSON Web Tokens (JWT), permitiendo autenticación segura, autorización basada en roles y protección contra amenazas comunes en aplicaciones web.

## Tecnologías Utilizadas

* Java 21
* Spring Boot
* Spring Security
* Spring Data JPA
* JWT (JSON Web Tokens)
* H2 Database
* Maven
* Jsoup
* Hibernate

## Funcionalidades Principales

* Gestión de usuarios
* Registro de clientes
* Registro interno de empleados y gerentes
* Gestión de productos
* Gestión de categorías
* Control de inventario
* Gestión de ventas
* Carrito de compras
* Autenticación JWT
* Control de acceso basado en roles

## Roles Implementados

### Cliente

* Registro público
* Acceso al carrito de compras
* Consulta de información autorizada

### Empleado

* Gestión de inventario
* Gestión de ventas
* Gestión de categorías

### Gerente

* Administración completa del sistema
* Gestión de usuarios
* Alta, modificación y eliminación de productos
* Registro interno de nuevos usuarios

## Seguridad Implementada

### Autenticación

* Spring Security
* JWT
* BCrypt para cifrado de contraseñas
* Arquitectura Stateless

### Autorización

* ROLE_CLIENTE
* ROLE_EMPLEADO
* ROLE_GERENTE

### Protección contra amenazas

* SQL Injection mediante Spring Data JPA
* XSS mediante sanitización de entradas con Jsoup
* CSRF mitigado mediante JWT Stateless
* Bloqueo temporal de intentos fallidos mediante SuspiciousActivityService

## Configuración

### Clonar repositorio

```bash
git clone <url-repositorio>
```

### Ejecutar proyecto

```bash
mvn spring-boot:run
```

### Acceso H2

URL:

```text
http://localhost:8080/h2-console
```

## Endpoints de Autenticación

### Registro Cliente

```http
POST /api/auth/register
```

### Registro Interno

```http
POST /api/auth/registro-interno
```

### Login

```http
POST /api/auth/login
```

## Autor

Proyecto desarrollado para la asignatura de Seguridad en Aplicaciones Web utilizando Spring Boot y Spring Security.
