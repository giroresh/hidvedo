// SPDX-License-Identifier: MPL-2.0

// Our server only accepts changes with this header, see the description.
SwaggerUIBundle({
  url: "/api/v1/openapi.yaml",
  dom_id: "#ui",
  deepLinking: true,
  // Nothing is sent to a validator on the internet.
  validatorUrl: null,
  requestInterceptor: (r) => {
    if (r.method && r.method !== "GET") r.headers["X-Hidvedo-Request"] = "1";
    return r;
  },
});
