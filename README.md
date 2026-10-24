# Wellness web y API

Laravel con React/Inertia, Fortify para autenticación web y Sanctum para la app móvil. Ambos accesos comparten la tabla users de MySQL.

## Desarrollo local

Requisitos: PHP 8.3 o posterior con pdo_mysql, Composer, Node.js y MySQL.

La configuración local utiliza la base wellness en 127.0.0.1:3306. Las credenciales se configuran únicamente en .env. El ejemplo con root sin contraseña corresponde a Laragon local.

Después de instalar dependencias y configurar .env:

    php artisan key:generate
    php artisan migrate
    npm install
    npm run build
    php artisan serve

Para editar la interfaz web en desarrollo, ejecutar npm run dev en otra terminal.

APP_URL=http://127.0.0.1:8083, SERVER_HOST=127.0.0.1 y SERVER_PORT=8083 definen la dirección local. Android Emulator accede a la API mediante http://10.0.2.2:8083/api.

## Autenticación móvil

Todas las solicitudes envían Accept: application/json. Las solicitudes POST con cuerpo usan Content-Type: application/json.

- POST /api/register: name, email, password, password_confirmation, device_name.
- POST /api/login: email, password, device_name; code cuando el usuario tenga verificación en dos pasos.
- GET /api/user: devuelve { user }; requiere Authorization: Bearer TOKEN.
- POST /api/logout: revoca únicamente el token enviado y devuelve 204; requiere Authorization: Bearer TOKEN.

Registro devuelve 201 y acceso devuelve 200 con user, token, token_type y expires_at.
Los tokens caducan a los 30 días. Nunca se guardan en texto plano en MySQL.
Una respuesta 422 con two_factor_required: true indica que se debe reenviar el acceso con el código de 6 dígitos.
Los códigos de recuperación y la gestión de la verificación en dos pasos están disponibles en la web.
Hay límites de intentos por correo/IP y por IP. Las respuestas 429 requieren esperar antes de reintentar.
Los endpoints de registro y acceso nunca reciben credenciales de MySQL.

La recuperación de contraseña y verificación de correo están disponibles en la web. MAIL_MAILER=log escribe los correos en storage/logs/laravel.log; para enviar correos reales se debe configurar el proveedor de correo y APP_URL con una dirección accesible.

## Verificaciones

    php artisan test
    vendor\bin\pint.bat --test
    vendor\bin\phpstan.bat analyse --no-progress
    npm run check
    npm run types:check
    npm run build

Las pruebas usan SQLite en memoria para no modificar los datos de MySQL.
