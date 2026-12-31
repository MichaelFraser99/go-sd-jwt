test:
	go test

fuzz:
	@for f in $$(go test -list '^Fuzz' | grep '^Fuzz'); do \
		go test -run='^$$' -fuzz="^$$f$$" -v -fuzztime=10s || exit 1; \
	done
