# Decisiones

## H0

- **Solo ficheros, sin captura en vivo.** El agente no puede afectar a la planta si
  nunca abre una interfaz de red. Un test revisa que no se usen funciones de envío.
- **Dependencias por hito.** Cada librería entra cuando se usa, para que su motivo
  quede claro en el commit.
- **Paquete en `src/`.** Los tests se ejecutan contra el paquete instalado y no
  contra la carpeta de trabajo.
- **Capturas e informes fuera de git.** Pueden contener datos sensibles.
