package util

// StringList converts an optional GraphQL list argument to a string slice.
// It returns nil when the argument is absent, which queries read as "no
// filter", and an empty slice for an empty list, which matches nothing.
func StringList(v interface{}) []string {
	list, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
