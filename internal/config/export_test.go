package config

// HoldParsing takes the turn to parse a payload, as a parse in progress
// would, until release is called.
func (s *Store) HoldParsing() (release func()) {
	s.parsing <- struct{}{}
	return func() { <-s.parsing }
}
