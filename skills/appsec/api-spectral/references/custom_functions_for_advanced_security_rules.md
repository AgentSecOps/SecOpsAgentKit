# Custom Functions for Advanced Security Rules

Detailed custom functions for advanced security rules for the `api-spectral` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

Create custom JavaScript functions for complex security validation:

```javascript
// spectral-functions/check-jwt-expiry.js
export default (targetVal, opts) => {
  // Validate JWT security scheme includes expiration
  if (targetVal.type === 'http' && targetVal.scheme === 'bearer') {
    if (!targetVal.bearerFormat || targetVal.bearerFormat !== 'JWT') {
      return [{
        message: 'Bearer authentication should specify JWT format'
      }];
    }
  }
  return [];
};
```

```yaml
# .spectral.yaml with custom function
functions:
  - check-jwt-expiry
functionsDir: ./spectral-functions

rules:
  jwt-security-check:
    description: Validate JWT security configuration
    severity: error
    given: $.components.securitySchemes[*]
    then:
      function: check-jwt-expiry
```

For the custom function API, see the [Spectral custom functions documentation](https://docs.stoplight.io/docs/spectral/a781e290eb9f9-custom-functions).
