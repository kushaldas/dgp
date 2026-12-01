'use strict';
window.addEventListener('DOMContentLoaded', () => {
  SwaggerUIBundle({url: '/openapi.json', dom_id: '#swagger-ui', deepLinking: true,
    validatorUrl: null, persistAuthorization: false, displayRequestDuration: true,
    presets: [SwaggerUIBundle.presets.apis], layout: 'BaseLayout'});
});
