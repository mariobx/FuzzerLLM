package godotenv

import "testing"

func TestCommentAtStartOfValuePanics(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic reproduced on Unmarshal(\"a=#\"): %v", r)
		}
	}()
	_, _ = Unmarshal("a=#")
}
