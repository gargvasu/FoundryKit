/* Local Swagger UI initializer — zero inline scripts, zero CDN calls, no token persistence. */
window.addEventListener("DOMContentLoaded", function () {
  window.ui = window.SwaggerUIBundle({
    url: "/api/v1/openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    persistAuthorization: false,
    withCredentials: true,
    presets: [
      window.SwaggerUIBundle.presets.apis,
      window.SwaggerUIStandalonePreset,
    ],
    layout: "BaseLayout",
    requestInterceptor: function (req) {
      if (req.url && req.url.startsWith("/") && window.location.origin) {
        req.headers = req.headers || {};
        if (req.method && !["GET", "HEAD"].includes(req.method.toUpperCase())) {
          req.credentials = "same-origin";
        }
      }
      return req;
    },
  });
});
