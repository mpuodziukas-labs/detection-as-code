.PHONY: verify test mutants regen
verify:
	/usr/bin/python3 -I verify.py

test:
	/usr/bin/python3 -m pytest -q -p no:cacheprovider

mutants:
	/usr/bin/python3 -I mutants.py

regen:
	/usr/bin/python3 -I regen.py

.PHONY: selftest
selftest: mutants  ## planted-bug run: every planted bug must be caught
