package db

// SchemaModeConfig is a persistence-ready configuration fragment. Consumers
// must load and enforce it before exposing the field in their runtime spec.
type SchemaModeConfig struct {
	SchemaMode string `json:"schema_mode,omitempty"`
}
