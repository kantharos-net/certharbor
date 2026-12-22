package api

// Secretish exposes the property-name pattern TestNoSecretShapedPropertiesInSpec
// uses, so the runtime response scan in package api_test reuses it, not a copy.
var Secretish = secretish
