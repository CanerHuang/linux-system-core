package platform

import "context"

type restoringKey struct{}

// Restoring marks ctx as the apply that puts the host back on the setting it
// was on before a change failed. The subsystems that tell strict from lenient
// take it as lenient: what the old setting names and the host refuses was
// refused before the change too, and refusing the put-back over it would
// leave the host on neither setting.
func Restoring(ctx context.Context) context.Context {
	return context.WithValue(ctx, restoringKey{}, true)
}

// IsRestoring reports whether ctx is marked so.
func IsRestoring(ctx context.Context) bool {
	v, _ := ctx.Value(restoringKey{}).(bool)
	return v
}
