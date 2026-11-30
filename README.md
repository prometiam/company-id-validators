# prometiam/company-id-validators

Offline validators for company registration numbers, for PHP 8.1 and later. It is the PHP port of the npm package [`prometiam-company-id-validators`](https://www.npmjs.com/package/prometiam-company-id-validators), with the same rules, the same messages and the same test vectors: each validator checks the shape of a number and, where the register publishes one, its check digit. Nothing leaves your process: no network call, no API key, no dependencies beyond `ext-mbstring` (and `ext-intl`, optional, for full-width Japanese and Taiwanese input).

```bash
composer require prometiam/company-id-validators
```

## Use

```php
use Prometiam\CompanyIdValidators\CompanyIdValidators as Validators;

Validators::validate('es-nif', 'A28015865');
// ['ok' => true, 'kind' => 'CIF — Sociedad Anónima (SA)', 'note' => null]

Validators::validate('es-nif', 'A28015866');
// ['ok' => false, 'reason' => 'Control character should be 5 or E, not 6.']

Validators::validate('gb-company', '00445790');
// ['ok' => true, 'kind' => 'UK company number (well-formed)', 'formatOnly' => true, 'note' => '...']

Validators::autoDetect('552032534');
// ['ok' => true, 'kind' => 'SIREN (legal unit)', ..., 'detectedAs' => 'fr-siren']
```

`validate($id, $input)` takes the `id` of a row of the [table of company identifier formats](https://www.prometiam.com/reference/company-identifiers?utm_source=packagist-validators&utm_medium=readme): `es-nif`, `fr-siren`, `au-abn`, `br-cnpj` and so on; `Validators::validators()` lists them. It throws `InvalidArgumentException` on an unknown id and lists the valid ones. Every function of the npm package is a public static method of the class under the same name (`validateEsNif`, `normaliseFiYtunnus`, `rawId`, `vatToCompanyNumber`, ...). The identifiers checked, country by country, are listed in the [npm package README](https://www.npmjs.com/package/prometiam-company-id-validators); they are the same here.

## What a result says

| Key | Meaning |
|---|---|
| `ok` | The number is well-formed and, where the register publishes a check digit, the check digit is right. |
| `checkDigit` | `'ok'`, `'bad'` (refused) or `'advisory_bad'` (accepted with a warning). |
| `reason` | Why a number was refused. |
| `kind`, `note` | What the number is, and what is worth knowing about it. |
| `display` | The normalised written form. |
| `formatOnly` | `true` where the register publishes no check digit: only the shape was tested. |

A valid shape and check digit prove a number is well-formed, not that a company holds it. The United Kingdom, Ireland, Cyprus and the United States publish no check digit (shape only). For the rows marked advisory, genuine numbers exist that fail the check, so a mismatch is accepted with `checkDigit` `advisory_bad`.

## Laravel

The [Prometiam PHP SDK](https://packagist.org/packages/prometiam/risk-api) ships a validation rule built on this package: `new CompanyIdRule('es-nif')`.

## Tests

No PHP tooling is needed beyond PHP itself: `php tests/run.php` runs the worked examples of the table (`tests/rows.json`) and a golden file of full results produced by the npm package (`tests/golden.json`, saved from the npm package). CI runs it on PHP 8.1, 8.2 and 8.3.

## Look the company up

A well-formed number is a reason to look the company up, not an answer. The [Prometiam API](https://www.prometiam.com/risk-api/docs?utm_source=packagist-validators&utm_medium=readme) returns the register record for a company number; each successful call costs credits. Plans are on the [pricing page](https://www.prometiam.com/pricing?utm_source=packagist-validators&utm_medium=readme).

## Licence

The code is MIT (see LICENSE). The table of formats behind the examples is published under CC BY 4.0; to credit it, use: "Company identifier formats by country, Prometiam (https://www.prometiam.com/reference/company-identifiers), licensed under CC BY 4.0."
