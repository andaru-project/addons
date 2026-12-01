# Repository rules

## Localization

Every text an add-on shows a person is translatable, and the lint makes it so
([Andaru's localization design](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-12-01-localization-design.md)):

- **Manifest:** every text field is an `{"i18n": "key"}` reference with its English in `<slug>/i18n/en.json`;
  `andaru-addon-lint` refuses English in the manifest. Only `name` and `application.name`, product names, stay plain.
- **Scripts:** a refusal a script returns is `{"i18n": "messages.<name>", "args": {...}}`, its English in `en.json`
  with `{name}` placeholders; Andaru refuses plain text. Configuration text and log lines are not shown as prose and
  stay as they are.
- **Not yet translatable:** `CHANGELOG.md`, shown as release notes, is English only until Andaru reads translated
  changelogs.
