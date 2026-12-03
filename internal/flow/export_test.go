package flow

import "time"

// NextLook exposes the back-off of waiting steps to the tests.
func (e *Engine) NextLook(waited time.Duration) time.Duration { e.init(); return e.nextLook(waited) }
