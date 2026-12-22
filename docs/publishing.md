# putting apkhawk on pypi

not published yet. name `apkhawk` was free on pypi when i checked
(2026-12-22), but free name is not a reservation, someone can
grab it. upload needs my pypi account + token. nobody else can
do that part, and the token never goes in this repo. ever.

## one-time setup, on pypi.org

1. make account, turn on 2fa. pypi basically forces it anyway.
2. account settings -> api tokens -> add token. first upload
   needs an account-scoped token because the project doesn't
   exist yet. after first upload, make a project-scoped token
   for apkhawk and delete the account one.
3. same dance on test.pypi.org if you want a dry run first.
   separate account, separate token. annoying but worth it once.

## build + check, every release

```bash
# bump version in pyproject.toml AND src/apkhawk/__init__.py
python3 -m venv .venv-build
.venv-build/bin/pip install build twine
rm -rf dist build
.venv-build/bin/python -m build
.venv-build/bin/twine check dist/*
```

then actually install the wheel somewhere clean and run it.
twine check passing is not the same as the thing working.

```bash
python3 -m venv /tmp/apkhawk-clean
/tmp/apkhawk-clean/bin/pip install dist/apkhawk-*.whl
/tmp/apkhawk-clean/bin/apkhawk --version
/tmp/apkhawk-clean/bin/apkhawk examples/sketchy-manifest.xml
```

0.5.0 passed all of that on 2026-12-22: twine check PASSED for
both sdist and wheel, clean venv install, `--help` fine, sketchy
manifest scan fine. just not uploaded.

0.6.0 (ipa support) passed the same on 2026-12-22: twine check
PASSED sdist+wheel, clean venv install, sketchy.ipa + sketchy
manifest both scan. also not uploaded, same token wait.

## upload

dry run first, testpypi:

```bash
.venv-build/bin/twine upload --repository testpypi dist/*
pip install -i https://test.pypi.org/simple/ apkhawk
```

looks right? real one:

```bash
.venv-build/bin/twine upload dist/*
```

username is `__token__`, password is the token. or set
`TWINE_USERNAME=__token__` and `TWINE_PASSWORD=<token>` in the
shell for that one command. not in a file in the repo. not in
chat. if a token ever leaks, delete it on pypi and make a new
one, don't just hope.

after upload: `pip install apkhawk` in a clean venv, run a scan,
then update the readme install section, it still says "not on
pypi yet" until then. tag the release commit too.

## later, maybe

trusted publishing from github actions would kill the token
juggling. pypi project settings -> publishing -> add github
publisher (nocoe-ohayo/apkhawk, workflow name, environment).
needs a release workflow in .github/workflows first. do it when
releases get frequent enough to be annoying. not yet.
