<?php

declare(strict_types=1);

namespace Prometiam\CompanyIdValidators;

use InvalidArgumentException;

/**
 * Offline validators for company registration numbers: a line-for-line port of the npm package
 * prometiam-company-id-validators. Same rules, same messages, same results.
 *
 * Every validate*() returns an array: 'ok' (bool) plus, depending on the identifier, 'checkDigit' ('ok' | 'bad' |
 * 'advisory_bad'), 'reason', 'kind', 'note', 'display' and 'formatOnly'. normalise*() return the written form or null.
 * No network, no dependencies; ext-mbstring is used for case folding, ext-intl (optional) for full-width digits.
 */
final class CompanyIdValidators
{
    public const LEI_COUNTRIES = ['DE', 'IT', 'IN', 'AT', 'GR', 'CN', 'VG', 'LU', 'KY', 'HU', 'PT', 'JE', 'LI', 'AE', 'GG', 'MX', 'TR', 'PA', 'SA', 'MT', 'IS', 'BS', 'MU', 'IM', 'BM', 'ZA', 'GI'];

    // ── helpers ──────────────────────────────────────────────────────────────
    private static function str(mixed $v): string
    {
        return $v === null ? '' : (string) $v;
    }

    private static function up(string $s): string
    {
        return mb_strtoupper($s, 'UTF-8');
    }

    /** preg_replace that returns '' instead of null on an invalid UTF-8 subject. */
    private static function sub(string $re, string $repl, string $s): string
    {
        return preg_replace($re, $repl, $s) ?? '';
    }

    private static function is(string $re, string $s): bool
    {
        return preg_match($re, $s) === 1;
    }

    /** JavaScript's trim(). */
    private static function jtrim(string $s): string
    {
        return self::sub('/^[\s\x{FEFF}]+|[\s\x{FEFF}]+$/u', '', $s);
    }

    private static function digits(mixed $s): string
    {
        return self::sub('/[^0-9]/', '', self::str($s));
    }

    private static function clean(mixed $s): string
    {
        return self::sub('/[\s.\-\/]/u', '', self::up(self::str($s)));
    }

    /** Separators removed, then digits only; a letter fails the shape instead of being dropped. */
    private static function strictDigits(mixed $s): ?string
    {
        $c = self::sub('/[\s.\-\/]/u', '', self::str($s));
        return self::is('/^[0-9]+$/D', $c) ? $c : null;
    }

    /** @return array<string,mixed> */
    private static function bad(string $reason): array
    {
        return ['ok' => false, 'checkDigit' => 'bad', 'reason' => $reason];
    }

    /** NFKC where ext-intl is there, else the full-width ASCII block and the ideographic space. */
    private static function nfkc(string $s): string
    {
        if (class_exists(\Normalizer::class)) {
            $n = \Normalizer::normalize($s, \Normalizer::FORM_KC);
            return $n === false ? $s : $n;
        }
        // ponytail: without ext-intl only the full-width forms are folded; install ext-intl for full NFKC.
        $s = str_replace("\u{3000}", ' ', $s);
        return self::sub_cb('/[\x{FF01}-\x{FF5E}]/u', static fn (array $m): string => mb_chr(mb_ord($m[0], 'UTF-8') - 0xFEE0, 'UTF-8'), $s);
    }

    private static function sub_cb(string $re, callable $cb, string $s): string
    {
        return preg_replace_callback($re, $cb, $s) ?? '';
    }

    private static function sum(array $weights, string $body): int
    {
        $a = 0;
        foreach ($weights as $i => $w) {
            $a += $w * (int) $body[$i];
        }
        return $a;
    }

    // ── Spain: NIF / NIE / CIF ──────────────────────────────────────────────
    private const DNI_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';
    private const CIF_CONTROL_LETTERS = 'JABCDEFGHI';
    private const CIF_FORMS = [
        'A' => 'Sociedad Anónima (SA)', 'B' => 'Sociedad Limitada (SL/SRL)', 'C' => 'Sociedad Colectiva',
        'D' => 'Sociedad Comanditaria', 'E' => 'Comunidad de bienes', 'F' => 'Sociedad Cooperativa',
        'G' => 'Asociación / fundación', 'H' => 'Comunidad de propietarios', 'J' => 'Sociedad Civil',
        'N' => 'Entidad extranjera', 'P' => 'Corporación local', 'Q' => 'Organismo público',
        'R' => 'Congregación religiosa', 'S' => 'Órgano de la Administración', 'U' => 'Unión Temporal de Empresas',
        'V' => 'Otro tipo', 'W' => 'Establecimiento permanente de entidad no residente',
    ];

    public static function validateEsNif(mixed $input): array
    {
        $v = self::clean($input);
        if (!self::is('/^[A-Z0-9]{9}$/D', $v)) {
            return ['ok' => false, 'reason' => 'A Spanish NIF/CIF is 9 characters.'];
        }
        if (self::is('/^[0-9]{8}[A-Z]$/D', $v)) {
            $expected = self::DNI_LETTERS[((int) substr($v, 0, 8)) % 23];
            return $v[8] === $expected
                ? ['ok' => true, 'kind' => 'DNI (individual)', 'note' => 'This is a personal DNI, not a company identifier.']
                : ['ok' => false, 'reason' => "Check letter should be {$expected}, not {$v[8]}."];
        }
        if (self::is('/^[XYZ][0-9]{7}[A-Z]$/D', $v)) {
            $prefix = ['X' => '0', 'Y' => '1', 'Z' => '2'][$v[0]];
            $expected = self::DNI_LETTERS[((int) ($prefix . substr($v, 1, 7))) % 23];
            return $v[8] === $expected
                ? ['ok' => true, 'kind' => 'NIE (foreign individual)', 'note' => 'This is a personal NIE, not a company identifier.']
                : ['ok' => false, 'reason' => "Check letter should be {$expected}, not {$v[8]}."];
        }
        if (self::is('/^[ABCDEFGHJNPQRSUVW][0-9]{7}[0-9A-J]$/D', $v)) {
            $body = substr($v, 1, 7);
            $even = 0;
            $odd = 0;
            for ($i = 0; $i < 7; $i++) {
                $n = (int) $body[$i];
                if ($i % 2 === 0) {
                    $d = $n * 2;
                    $odd += $d > 9 ? $d - 9 : $d;
                } else {
                    $even += $n;
                }
            }
            $controlDigit = (10 - (($even + $odd) % 10)) % 10;
            $controlLetter = self::CIF_CONTROL_LETTERS[$controlDigit];
            $given = $v[8];
            if ($given === (string) $controlDigit || $given === $controlLetter) {
                return ['ok' => true, 'kind' => 'CIF — ' . (self::CIF_FORMS[$v[0]] ?? 'company'), 'note' => null];
            }
            return ['ok' => false, 'reason' => "Control character should be {$controlDigit} or {$controlLetter}, not {$given}."];
        }
        return ['ok' => false, 'reason' => 'Not a recognised NIF, NIE or CIF pattern.'];
    }

    // ── France: SIREN (9) and SIRET (14), both Luhn ─────────────────────────
    private static function luhnOk(string $num): bool
    {
        $sum = 0;
        $n = strlen($num);
        for ($i = 0; $i < $n; $i++) {
            $d = (int) $num[$n - 1 - $i];
            if ($i % 2 === 1) {
                $d *= 2;
                if ($d > 9) {
                    $d -= 9;
                }
            }
            $sum += $d;
        }
        return $sum % 10 === 0;
    }

    public static function validateFrSiren(mixed $input): array
    {
        $v = self::digits($input);
        if (strlen($v) !== 9) {
            return ['ok' => false, 'reason' => 'A SIREN is exactly 9 digits.'];
        }
        return self::luhnOk($v)
            ? ['ok' => true, 'kind' => 'SIREN (legal unit)', 'note' => 'Identifies the legal entity. The SIRET adds a 5-digit establishment suffix.']
            : ['ok' => false, 'reason' => 'Fails the Luhn check digit.'];
    }

    public static function validateFrSiret(mixed $input): array
    {
        $v = self::digits($input);
        if (strlen($v) !== 14) {
            return ['ok' => false, 'reason' => 'A SIRET is exactly 14 digits (9-digit SIREN + 5-digit NIC).'];
        }
        if (str_starts_with($v, '356000000')) {
            return array_sum(array_map('intval', str_split($v))) % 5 === 0
                ? ['ok' => true, 'kind' => 'SIRET (La Poste)', 'note' => 'La Poste SIRETs use the special digit-sum rule, not Luhn.']
                : ['ok' => false, 'reason' => 'La Poste SIRET must have digits summing to a multiple of 5.'];
        }
        return self::luhnOk($v)
            ? ['ok' => true, 'kind' => 'SIRET (establishment)', 'note' => 'SIREN ' . substr($v, 0, 9) . ' · NIC ' . substr($v, 9)]
            : ['ok' => false, 'reason' => 'Fails the Luhn check digit.'];
    }

    // ── Poland: NIP (10) and REGON (9 or 14) ────────────────────────────────
    public static function validatePlNip(mixed $input): array
    {
        $v = self::digits($input);
        if (strlen($v) !== 10) {
            return ['ok' => false, 'reason' => 'A NIP is exactly 10 digits.'];
        }
        $check = self::sum([6, 5, 7, 2, 3, 4, 5, 6, 7], $v) % 11;
        if ($check === 10) {
            return ['ok' => false, 'reason' => 'Invalid: the weighted sum gives 10, which is never a valid NIP check digit.'];
        }
        return $check === (int) $v[9]
            ? ['ok' => true, 'kind' => 'NIP (tax number)', 'note' => 'Every Polish business has one, including sole traders. Prefix with PL for the EU VAT number.']
            : ['ok' => false, 'reason' => "Check digit should be {$check}, not {$v[9]}."];
    }

    private static function plRegonRun(array $weights, string $body, string $expected): bool
    {
        $s = self::sum($weights, $body) % 11;
        $c = $s === 10 ? 0 : $s;
        return $c === (int) $expected;
    }

    public static function validatePlRegon(mixed $input): array
    {
        $v = self::digits($input);
        if (strlen($v) === 9) {
            return self::plRegonRun([8, 9, 2, 3, 4, 5, 6, 7], $v, $v[8])
                ? ['ok' => true, 'kind' => 'REGON-9 (entity)', 'note' => 'Statistical number issued by GUS.']
                : ['ok' => false, 'reason' => 'Fails the REGON-9 check digit.'];
        }
        if (strlen($v) === 14) {
            $nine = self::plRegonRun([8, 9, 2, 3, 4, 5, 6, 7], $v, $v[8]);
            $full = self::plRegonRun([2, 4, 8, 5, 0, 9, 7, 3, 6, 1, 2, 4, 8], $v, $v[13]);
            return $nine && $full
                ? ['ok' => true, 'kind' => 'REGON-14 (local unit)', 'note' => 'Parent entity REGON-9: ' . substr($v, 0, 9)]
                : ['ok' => false, 'reason' => 'Fails the REGON-14 check digit.'];
        }
        return ['ok' => false, 'reason' => 'A REGON is 9 digits (entity) or 14 digits (local unit).'];
    }

    // ── Norway: organisasjonsnummer (9, mod 11) ─────────────────────────────
    public static function validateNoOrgnr(mixed $input): array
    {
        $v = self::digits($input);
        if (strlen($v) !== 9) {
            return ['ok' => false, 'reason' => 'A Norwegian organisation number is exactly 9 digits.'];
        }
        $rem = self::sum([3, 2, 7, 6, 5, 4, 3, 2], $v) % 11;
        $check = $rem === 0 ? 0 : 11 - $rem;
        if ($check === 10) {
            return ['ok' => false, 'reason' => 'Invalid: the mod-11 remainder gives 10, which is never issued.'];
        }
        if ($check !== (int) $v[8]) {
            return ['ok' => false, 'reason' => "Check digit should be {$check}, not {$v[8]}."];
        }
        $low = (int) $v < 800000000;
        return [
            'ok' => true,
            'kind' => 'Organisasjonsnummer',
            'note' => $low
                ? 'Check digit passes, but numbers in issue start around 810 000 000 — verify this is an organisation number and not another 9-digit identifier.'
                : 'Registered in Enhetsregisteret at Brønnøysundregistrene.',
        ];
    }

    // ── UK and Ireland: format only ─────────────────────────────────────────
    public static function validateGbCompanyNumber(mixed $input): array
    {
        $v = self::clean($input);
        if (!self::is('/^([0-9]{8}|[A-Z]{2}[0-9]{6})$/D', $v)) {
            return ['ok' => false, 'reason' => 'A UK company number is 8 digits, or 2 letters followed by 6 digits (e.g. SC123456, NI123456).'];
        }
        $prefix = self::is('/^[A-Z]{2}/', $v) ? substr($v, 0, 2) : null;
        $known = [
            'SC' => 'Scotland', 'NI' => 'Northern Ireland', 'OC' => 'LLP (England & Wales)', 'SO' => 'LLP (Scotland)',
            'NC' => 'LLP (Northern Ireland)', 'FC' => 'Overseas company', 'GE' => 'European Economic Interest Grouping',
            'IP' => 'Industrial & Provident society', 'RC' => 'Royal Charter', 'SP' => 'Scottish limited partnership',
            'LP' => 'Limited partnership', 'ZC' => 'Unregistered company',
        ];
        $jurisdiction = $prefix !== null ? ($known[$prefix] ?? null) : null;
        $unknownPrefix = $prefix !== null && $jurisdiction === null;
        $r = [
            'ok' => true,
            'kind' => 'UK company number (well-formed)',
            'note' => ($jurisdiction !== null ? $jurisdiction . '. ' : '')
                . ($unknownPrefix ? "\"{$prefix}\" is not a prefix we recognise — double-check it. " : '')
                . 'Companies House numbers carry NO check digit, so this confirms the format only — it does not confirm the company exists.',
            'formatOnly' => true,
        ];
        if ($unknownPrefix) {
            $r['unknownPrefix'] = true;
        }
        return $r;
    }

    public static function validateIeCro(mixed $input): array
    {
        $v = self::digits($input);
        if (strlen($v) < 4 || strlen($v) > 7) {
            return ['ok' => false, 'reason' => 'A CRO number is a plain integer, typically 5 to 7 digits.'];
        }
        return [
            'ok' => true,
            'kind' => 'CRO number (well-formed)',
            'note' => 'Irish CRO numbers carry NO check digit and no letter prefix, so this confirms the format only — it does not confirm the company exists.',
            'formatOnly' => true,
        ];
    }

    // ── Finland ─────────────────────────────────────────────────────────────
    private const FI_WEIGHTS = [7, 9, 10, 5, 8, 4, 2];

    /** @return array{body:string,check:int}|null */
    private static function fiParts(mixed $input): ?array
    {
        $d = self::strictDigits($input);
        if ($d === null) {
            return null;
        }
        if (strlen($d) === 7) {
            return ['body' => '0' . substr($d, 0, 6), 'check' => (int) $d[6]];
        }
        if (strlen($d) === 8) {
            return ['body' => substr($d, 0, 7), 'check' => (int) $d[7]];
        }
        return null;
    }

    private static function fiCheckDigit(string $body): ?int
    {
        $r = self::sum(self::FI_WEIGHTS, $body) % 11;
        return $r === 1 ? null : ($r === 0 ? 0 : 11 - $r);
    }

    public static function normaliseFiYtunnus(mixed $input): ?string
    {
        $p = self::fiParts($input);
        return $p ? "{$p['body']}-{$p['check']}" : null;
    }

    public static function validateFiYtunnus(mixed $input): array
    {
        $p = self::fiParts($input);
        if (!$p) {
            return self::bad(self::strictDigits($input) === null
                ? 'A Y-tunnus is digits only: 7 digits, a hyphen and a check digit.'
                : 'A Y-tunnus is 7 digits, a hyphen and a check digit (8 digits in all).');
        }
        $expected = self::fiCheckDigit($p['body']);
        if ($expected === null) {
            return self::bad('Invalid: the mod-11 remainder is 1, so no check digit exists for this number and it is never issued.');
        }
        if ($expected !== $p['check']) {
            return self::bad("Check digit should be {$expected}, not {$p['check']}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => "{$p['body']}-{$p['check']}",
            'kind' => 'Y-tunnus (business ID)',
            'note' => 'Issued by the Patent and Registration Office (PRH) with the Tax Administration to every registered Finnish business and organisation, sole traders included. Drop the hyphen and prefix FI for the VAT number.',
        ];
    }

    // ── Sweden ──────────────────────────────────────────────────────────────
    private static function luhnCheckDigit(string $body): int
    {
        $sum = 0;
        $n = strlen($body);
        for ($i = 0; $i < $n; $i++) {
            $d = (int) $body[$n - 1 - $i];
            if ($i % 2 === 0) {
                $d *= 2;
                if ($d > 9) {
                    $d -= 9;
                }
            }
            $sum += $d;
        }
        return (10 - ($sum % 10)) % 10;
    }

    private static function seCore(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        if ($d === null) {
            return null;
        }
        if (strlen($d) === 12 && str_starts_with($d, '16')) {
            return substr($d, 2);
        }
        return strlen($d) === 10 ? $d : null;
    }

    public static function normaliseSeOrgnr(mixed $input): ?string
    {
        $c = self::seCore($input);
        return $c !== null && (int) $c[2] >= 2 ? substr($c, 0, 6) . '-' . substr($c, 6) : null;
    }

    public static function looksLikePersonnummer(mixed $input): bool
    {
        $d = self::strictDigits($input);
        if ($d === null) {
            return false;
        }
        if (strlen($d) === 12) {
            if (!in_array(substr($d, 0, 2), ['18', '19', '20'], true)) {
                return false;
            }
            $core = substr($d, 2);
        } elseif (strlen($d) === 10) {
            $core = $d;
        } else {
            return false;
        }
        if ($core[2] !== '0' && $core[2] !== '1') {
            return false;
        }
        if (self::luhnCheckDigit(substr($core, 0, 9)) !== (int) $core[9]) {
            return false;
        }
        $month = (int) substr($core, 2, 2);
        $day = (int) substr($core, 4, 2);
        if ($month < 1 || $month > 12) {
            return false;
        }
        $limit = $month === 2 ? 29 : (in_array($month, [4, 6, 9, 11], true) ? 30 : 31);
        return ($day >= 1 && $day <= $limit) || ($day >= 61 && $day <= 60 + $limit);
    }

    public static function validateSeOrgnr(mixed $input): array
    {
        $c = self::seCore($input);
        if ($c === null) {
            return self::bad(self::strictDigits($input) === null
                ? 'A Swedish organisation number is digits only: 10 digits, written NNNNNN-NNNN.'
                : 'A Swedish organisation number is exactly 10 digits, written NNNNNN-NNNN (12 digits with a leading 16).');
        }
        if ((int) $c[2] < 2) {
            return self::bad(self::looksLikePersonnummer($input)
                ? 'This has the shape of a personal identity number (personnummer), which is not a company identifier. The third digit of an organisation number is 2 or higher.'
                : 'The third digit of an organisation number is 2 or higher. A lower one is the shape of a personal identity number, not a company.');
        }
        $expected = self::luhnCheckDigit(substr($c, 0, 9));
        if ($expected !== (int) $c[9]) {
            return self::bad("Check digit should be {$expected}, not {$c[9]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => substr($c, 0, 6) . '-' . substr($c, 6),
            'kind' => 'Organisationsnummer',
            'note' => 'Identifies a legal entity registered in Sweden. A sole trader is identified by their personal identity number instead, which this validator does not accept. The VAT number is SE, these 10 digits and 01.',
        ];
    }

    // ── Belgium ─────────────────────────────────────────────────────────────
    private static function beCore(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        if ($d === null) {
            return null;
        }
        if (strlen($d) === 9) {
            $d = '0' . $d;
        }
        return strlen($d) === 10 && ($d[0] === '0' || $d[0] === '1') ? $d : null;
    }

    public static function normaliseBeEnterprise(mixed $input): ?string
    {
        $d = self::beCore($input);
        return $d !== null ? $d[0] . substr($d, 1, 3) . '.' . substr($d, 4, 3) . '.' . substr($d, 7) : null;
    }

    public static function validateBeEnterprise(mixed $input): array
    {
        $d = self::beCore($input);
        if ($d === null) {
            $s = self::strictDigits($input);
            if ($s === null) {
                return self::bad('A Belgian enterprise number is digits only: 10 digits, written 0NNN.NNN.NNN.');
            }
            if (strlen($s) === 10) {
                return self::bad('A Belgian enterprise number starts with 0 or 1.');
            }
            return self::bad('A Belgian enterprise number is exactly 10 digits, written 0NNN.NNN.NNN.');
        }
        $expected = 97 - (((int) substr($d, 0, 8)) % 97);
        if ($expected !== (int) substr($d, 8)) {
            return self::bad('Check digits should be ' . sprintf('%02d', $expected) . ', not ' . substr($d, 8) . '.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => self::normaliseBeEnterprise($d),
            'kind' => 'Enterprise number (KBO/BCE)',
            'note' => 'Registered in the Crossroads Bank for Enterprises. The Belgian VAT number is BE plus these 10 digits, for an entity that is VAT-registered.',
        ];
    }

    // ── Croatia ─────────────────────────────────────────────────────────────
    private static function iso7064Mod1110(string $body): int
    {
        $t = 10;
        $n = strlen($body);
        for ($i = 0; $i < $n; $i++) {
            $t = ((int) $body[$i] + $t) % 10;
            if ($t === 0) {
                $t = 10;
            }
            $t = ($t * 2) % 11;
        }
        return (11 - $t) % 10;
    }

    public static function validateHrOib(mixed $input): array
    {
        $d = self::strictDigits($input);
        if ($d === null) {
            return self::bad('An OIB is digits only: exactly 11.');
        }
        if (strlen($d) !== 11) {
            return self::bad(strlen($d) === 9
                ? 'An OIB is exactly 11 digits. Nine digits is the length of an MBS, the court-register number, which is a different identifier.'
                : 'An OIB is exactly 11 digits.');
        }
        $expected = self::iso7064Mod1110(substr($d, 0, 10));
        if ($expected !== (int) $d[10]) {
            return self::bad("Check digit should be {$expected}, not {$d[10]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'OIB (personal identification number)',
            'note' => 'Issued to companies and to individuals alike, so a valid OIB does not say which. It is not the court-register number (MBS). The Croatian VAT number is HR plus the OIB.',
        ];
    }

    public static function normaliseHrMbs(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        if ($d === null) {
            return null;
        }
        $m = strlen($d) === 8 ? '0' . $d : $d;
        return strlen($m) === 9 ? $m : null;
    }

    public static function validateHrMbs(mixed $input): array
    {
        $m = self::normaliseHrMbs($input);
        if ($m === null) {
            $s = self::strictDigits($input);
            if ($s === null) {
                return self::bad('An MBS is digits only: 9 digits.');
            }
            return self::bad(strlen($s) === 11
                ? 'An MBS is 9 digits. Eleven digits is the length of an OIB, the tax identifier, which is a different number.'
                : 'An MBS is exactly 9 digits.');
        }
        $expected = self::iso7064Mod1110(substr($m, 0, 8));
        if ($expected === (int) $m[8]) {
            return [
                'ok' => true,
                'checkDigit' => 'ok',
                'display' => $m,
                'kind' => 'MBS (court register number)',
                'note' => 'The number a legal entity holds in the Croatian court register (matični broj subjekta). The OIB is a different number, the tax identifier.',
            ];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $m,
            'kind' => 'MBS (well-formed)',
            'note' => "The length is right, but the check digit should be {$expected}, not {$m[8]}. The court register itself documents a few legacy numbers with an incorrectly computed check digit, so this is a warning and not a rejection: it does not confirm the company exists.",
        ];
    }

    // ── Denmark ─────────────────────────────────────────────────────────────
    private const DK_WEIGHTS = [2, 7, 6, 5, 4, 3, 2, 1];

    public static function normaliseDkCvr(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        return $d !== null && strlen($d) === 8 ? $d : null;
    }

    public static function validateDkCvr(mixed $input): array
    {
        $d = self::normaliseDkCvr($input);
        if ($d === null) {
            return self::bad(self::strictDigits($input) === null
                ? 'A CVR number is digits only: exactly 8.'
                : 'A CVR number is exactly 8 digits.');
        }
        if (self::sum(self::DK_WEIGHTS, $d) % 11 === 0) {
            return [
                'ok' => true,
                'checkDigit' => 'ok',
                'display' => $d,
                'kind' => 'CVR number',
                'note' => 'Issued by the Danish Business Authority (Erhvervsstyrelsen) in the Central Business Register. The Danish VAT number is DK plus these 8 digits.',
            ];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $d,
            'kind' => 'CVR number (well-formed)',
            'note' => 'The length is right, but the mod-11 check does not pass. It is a guide, not a rule: some genuine CVR numbers fail it, so this is a warning and not a rejection, and it does not confirm the company exists.',
        ];
    }

    // ── Netherlands ─────────────────────────────────────────────────────────
    public static function normaliseNlKvk(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        return $d !== null && strlen($d) === 8 && $d !== '00000000' ? $d : null;
    }

    public static function validateNlKvk(mixed $input): array
    {
        $d = self::normaliseNlKvk($input);
        if ($d === null) {
            return self::bad(self::strictDigits($input) === null
                ? 'A KVK number is digits only: exactly 8.'
                : 'A KVK number is exactly 8 digits, and not all zeros.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'formatOnly' => true,
            'display' => $d,
            'kind' => 'KVK number (well-formed)',
            'note' => 'Dutch KVK numbers carry no check digit, so this confirms the shape only. The Dutch VAT number (NL, nine digits, B and two digits) is a separate number and cannot be derived from it.',
        ];
    }

    // ── Serbia ──────────────────────────────────────────────────────────────
    private const RS_WEIGHTS = [9, 4, 5, 6, 7, 8, 9];

    public static function normaliseRsMb(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        if ($d === null || strlen($d) > 8) {
            return null;
        }
        $p = str_pad($d, 8, '0', STR_PAD_LEFT);
        return $p === '00000000' ? null : $p;
    }

    public static function validateRsMb(mixed $input): array
    {
        $d = self::normaliseRsMb($input);
        if ($d === null) {
            $s = self::strictDigits($input);
            if ($s === null) {
                return self::bad('A matični broj is digits only: 8 digits.');
            }
            if (strlen($s) === 13) {
                return self::bad('13 digits is a personal number (JMBG), not a matični broj.');
            }
            return self::bad('A matični broj is 8 digits (a shorter number is read with leading zeros restored), and not all zeros.');
        }
        $c = self::sum(self::RS_WEIGHTS, $d) % 11;
        $expected = $c === 10 ? 0 : $c;
        if ($expected !== (int) $d[7]) {
            return self::bad("Check digit should be {$expected}, not {$d[7]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'Matični broj (registry number)',
            'note' => 'The number a company holds in the Serbian Register of Business Entities (APR). The tax number (PIB) is a separate number and cannot be derived from it.',
        ];
    }

    // ── Slovenia ────────────────────────────────────────────────────────────
    private const SI_WEIGHTS = [7, 6, 5, 4, 3, 2];

    public static function normaliseSiMaticna(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        if ($d === null || (strlen($d) !== 7 && strlen($d) !== 10)) {
            return null;
        }
        $t = strlen($d) === 7 ? $d . '000' : $d;
        return str_ends_with($t, '000') && substr($t, 0, 7) !== '0000000' ? $t : null;
    }

    public static function validateSiMaticna(mixed $input): array
    {
        $d = self::normaliseSiMaticna($input);
        if ($d === null) {
            $s = self::strictDigits($input);
            if ($s === null) {
                return self::bad('A matična številka is digits only: 10 digits (or the 7-digit form).');
            }
            if (strlen($s) === 10) {
                return self::bad('A matična številka ends in 000 for a company; another ending is a business unit of it.');
            }
            return self::bad('A matična številka is 10 digits ending in 000 (or the 7-digit form without the 000).');
        }
        $c = 11 - (self::sum(self::SI_WEIGHTS, $d) % 11);
        $expected = $c === 10 ? 0 : $c;
        if ($expected !== (int) $d[6]) {
            return [
                'ok' => true,
                'formatOnly' => true,
                'checkDigit' => 'advisory_bad',
                'display' => $d,
                'kind' => 'Matična številka (well-formed)',
                'note' => "The shape is right, but the seventh digit should be {$expected}, not {$d[6]}. It is a guide, not a rule: some registered companies fail it, so this is a warning and not a rejection, and it does not confirm the entity exists.",
            ];
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'Matična številka (registry number)',
            'note' => 'The number a company holds in the Business Register of Slovenia (AJPES). The tax number (davčna številka) is a separate number and cannot be derived from it.',
        ];
    }

    // ── South Korea ─────────────────────────────────────────────────────────
    public static function normaliseKrCorpCode(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        if ($d === null || strlen($d) < 1 || strlen($d) > 8) {
            return null;
        }
        $p = str_pad($d, 8, '0', STR_PAD_LEFT);
        return $p === '00000000' ? null : $p;
    }

    public static function validateKrCorpCode(mixed $input): array
    {
        $d = self::normaliseKrCorpCode($input);
        if ($d === null) {
            return self::bad(self::strictDigits($input) === null
                ? 'An OpenDART corporation code is digits only: 8, with their leading zeros.'
                : 'An OpenDART corporation code is at most 8 digits, and not all zeros. A 10-digit business registration number or a 13-digit corporation registration number is a different identifier.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'formatOnly' => true,
            'display' => $d,
            'kind' => 'OpenDART corporation code (well-formed)',
            'note' => 'OpenDART corporation codes carry no check digit, so this confirms the shape only. The Korean business registration number and corporation registration number are separate identifiers.',
        ];
    }

    // ── Ukraine ─────────────────────────────────────────────────────────────
    private static function uaStrip(mixed $input): string
    {
        return self::sub('/^UA/i', '', self::jtrim(self::str($input)));
    }

    public static function normaliseUaEdrpou(mixed $input): ?string
    {
        $d = self::strictDigits(self::uaStrip($input));
        return $d !== null && strlen($d) >= 1 && strlen($d) <= 8 && (int) $d > 0 ? str_pad($d, 8, '0', STR_PAD_LEFT) : null;
    }

    public static function validateUaEdrpou(mixed $input): array
    {
        $d = self::normaliseUaEdrpou($input);
        if ($d === null) {
            return self::bad(self::strictDigits(self::uaStrip($input)) === null
                ? 'An EDRPOU is digits only (8 digits, an optional UA prefix).'
                : 'An EDRPOU is 8 digits (a shorter number is read with leading zeros restored, and not all zeros; 10 digits is a person\'s tax number).');
        }
        $n = (int) $d;
        $w = $n > 30000000 && $n < 60000000 ? [7, 1, 2, 3, 4, 5, 6] : [1, 2, 3, 4, 5, 6, 7];
        $r = self::sum($w, $d) % 11;
        if ($r === 10) {
            $r = self::sum(array_map(static fn (int $k): int => $k + 2, $w), $d) % 11;
            if ($r === 10) {
                $r = 0;
            }
        }
        if ($r !== (int) $d[7]) {
            return [
                'ok' => true,
                'formatOnly' => true,
                'checkDigit' => 'advisory_bad',
                'display' => $d,
                'kind' => 'EDRPOU (well-formed)',
                'note' => "The length is right, but the check digit should be {$r}, not {$d[7]}. It is a guide, not a rule: some genuine codes fail it, so this is a warning and not a rejection, and it does not confirm the entity exists.",
            ];
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'EDRPOU (identification code)',
            'note' => 'Registered in the Unified State Register of Legal Entities, Individual Entrepreneurs and Public Organisations. The VAT number (IPN) is a separate number issued by the tax service and cannot be derived from it.',
        ];
    }

    // ── Argentina ───────────────────────────────────────────────────────────
    private const AR_WEIGHTS = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];

    private static function arStrip(mixed $input): string
    {
        return self::sub('/^(?:CUIT|CUIL|CDI)/i', '', self::jtrim(self::str($input)));
    }

    private static function arDigits(mixed $input): ?string
    {
        $d = self::strictDigits(self::arStrip($input));
        return $d !== null && self::is('/^(?:30|33|34)[0-9]{9}$/D', $d) ? $d : null;
    }

    private static function arCheckDigit(string $body10): ?int
    {
        $r = 11 - (self::sum(self::AR_WEIGHTS, $body10) % 11);
        return $r === 10 ? null : ($r === 11 ? 0 : $r);
    }

    public static function normaliseArCuit(mixed $input): ?string
    {
        $d = self::arDigits($input);
        return $d !== null ? substr($d, 0, 2) . '-' . substr($d, 2, 8) . '-' . $d[10] : null;
    }

    public static function validateArCuit(mixed $input): array
    {
        $d = self::arDigits($input);
        if ($d === null) {
            $s = self::strictDigits(self::arStrip($input));
            if ($s === null) {
                return self::bad('A CUIT is digits only: 11 digits, written 30-70308853-4.');
            }
            if (strlen($s) === 11 && self::is('/^(?:20|23|24|27)/', $s)) {
                return self::bad('Prefix 20, 23, 24 and 27 are the CUIT and CUIL of people, not of a company (30, 33 or 34).');
            }
            return self::bad('A company CUIT is 11 digits starting 30, 33 or 34.');
        }
        $expected = self::arCheckDigit(substr($d, 0, 10));
        if ($expected === null || $expected !== (int) $d[10]) {
            return self::bad('Check digit should be ' . ($expected === null ? 'none (this prefix and body give no valid number)' : (string) $expected) . ", not {$d[10]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => substr($d, 0, 2) . '-' . substr($d, 2, 8) . '-' . $d[10],
            'kind' => 'CUIT (tax identification key)',
            'note' => 'The number ARCA, the Argentine tax authority, gives a legal entity; the Registro Nacional de Sociedades is built on it. Whether the company is registered for IVA (VAT) is not in the register.',
        ];
    }

    // ── Ecuador ─────────────────────────────────────────────────────────────
    private const EC_RUC = '/^(?:0[1-9]|1[0-9]|2[0-4]|30)[69][0-9]{7}001$/D';

    public static function normaliseEcRuc(mixed $input): ?string
    {
        $d = self::strictDigits(self::jtrim(self::str($input)));
        if ($d === null) {
            return null;
        }
        $p = strlen($d) === 12 ? '0' . $d : $d;
        return self::is(self::EC_RUC, $p) ? $p : null;
    }

    public static function validateEcRuc(mixed $input): array
    {
        $d = self::normaliseEcRuc($input);
        if ($d === null) {
            $s = self::strictDigits(self::jtrim(self::str($input)));
            if ($s === null) {
                return self::bad('A RUC is digits only: 13 for a company.');
            }
            if (strlen($s) === 13 && self::is('/^[0-5]$/', $s[2])) {
                return self::bad('A RUC with a third digit 0 to 5 belongs to a natural person, not to a company.');
            }
            if (strlen($s) === 13 && substr($s, 10) !== '001') {
                return self::bad('A company RUC ends in 001; another ending is an establishment of it.');
            }
            return self::bad('A company RUC is 13 digits: province, a third digit 9 (or 6 for a public entity), serial, check digit and 001.');
        }
        $w = $d[2] === '9' ? [4, 3, 2, 7, 6, 5, 4, 3, 2] : [3, 2, 7, 6, 5, 4, 3, 2];
        $c0 = 11 - (self::sum($w, $d) % 11);
        $c = $c0 === 11 ? 0 : $c0;
        $pos = count($w);
        if ($c > 9 || $c !== (int) $d[$pos]) {
            return [
                'ok' => true,
                'formatOnly' => true,
                'checkDigit' => 'advisory_bad',
                'display' => $d,
                'kind' => 'RUC (well-formed)',
                'note' => 'The shape is right, but the check digit should be ' . ($c > 9 ? 'one that is never issued' : (string) $c) . ", not {$d[$pos]}. It is a guide, not a rule: since 2020 the numbers of the Sociedades por Acciones Simplificadas are plain serials, so this is a warning and not a rejection, and it does not confirm the company exists.",
            ];
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'RUC (tax number)',
            'note' => 'The tax number of an Ecuadorian company, which the Superintendencia de Compañías and the Servicio de Rentas Internas both use. There is no separate VAT number.',
        ];
    }

    // ── Chile ───────────────────────────────────────────────────────────────
    private static function clText(mixed $input): string
    {
        return self::sub('/^RUT/', '', self::sub('/[\s.\-\/]/u', '', self::up(self::str($input))));
    }

    /** @return array{body:string,dv:string}|null */
    private static function clParse(mixed $input): ?array
    {
        $t = self::clText($input);
        if (preg_match('/^([0-9]{8})([0-9K])$/D', $t, $m) === 1 && (int) $m[1] >= 50000000) {
            return ['body' => $m[1], 'dv' => $m[2]];
        }
        return null;
    }

    private static function clCheckDigit(string $body): string
    {
        $sum = 0;
        $k = 2;
        for ($i = strlen($body) - 1; $i >= 0; $i--) {
            $sum += (int) $body[$i] * $k;
            $k = $k === 7 ? 2 : $k + 1;
        }
        $r = 11 - ($sum % 11);
        return $r === 11 ? '0' : ($r === 10 ? 'K' : (string) $r);
    }

    public static function normaliseClRut(mixed $input): ?string
    {
        $p = self::clParse($input);
        return $p ? "{$p['body']}-{$p['dv']}" : null;
    }

    public static function validateClRut(mixed $input): array
    {
        $p = self::clParse($input);
        if (!$p) {
            $t = self::clText($input);
            if (self::is('/^[0-9]{7,8}[0-9K]$/D', $t) && (int) substr($t, 0, -1) < 50000000) {
                return self::bad('A RUT below 50,000,000 belongs to a natural person, not to a company.');
            }
            return self::bad('A company RUT is eight digits from 50,000,000, a dash and the check digit (0 to 9 or K), written 76.286.049-K.');
        }
        $expected = self::clCheckDigit($p['body']);
        if ($expected !== $p['dv']) {
            return self::bad("Check digit should be {$expected}, not {$p['dv']}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => "{$p['body']}-{$p['dv']}",
            'kind' => 'RUT (tax identification number)',
            'note' => 'The tax number the Servicio de Impuestos Internos gives a Chilean legal entity. There is no separate VAT number in the register.',
        ];
    }

    // ── Uruguay, Dominican Republic, Peru, Guatemala, Paraguay ──────────────
    /** Separators and a leading label word dropped, upper case (the JS .toUpperCase().replace(/[\s.\-/]/g, '').replace(/^LABEL/, '')). */
    private static function lbl(mixed $input, string $label): string
    {
        return self::sub('/^' . $label . '/', '', self::sub('/[\s.\-\/]/u', '', self::up(self::str($input))));
    }

    public static function normaliseUyRut(mixed $input): ?string
    {
        $t = self::lbl($input, 'RUT');
        return self::is('/^[0-9]{12}$/D', $t) ? $t : null;
    }

    public static function validateUyRut(mixed $input): array
    {
        $t = self::normaliseUyRut($input);
        if ($t === null) {
            return self::bad('A Uruguayan RUT is 12 digits.');
        }
        $d = 11 - (self::sum([4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2], $t) % 11);
        $expected = $d === 11 ? '0' : ($d === 10 ? '' : (string) $d);
        if ($expected !== $t[11]) {
            return self::bad($expected === '' ? 'No check digit fits this number.' : "Check digit should be {$expected}, not {$t[11]}.");
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => $t, 'kind' => 'RUT (taxpayer number)', 'note' => 'The taxpayer number the Dirección General Impositiva gives a Uruguayan legal entity.'];
    }

    public static function normaliseDoRnc(mixed $input): ?string
    {
        $t = self::lbl($input, 'RNC');
        return self::is('/^[0-9]{9}$/D', $t) ? $t : null;
    }

    public static function validateDoRnc(mixed $input): array
    {
        $t = self::normaliseDoRnc($input);
        if ($t === null) {
            return self::bad('A Dominican company RNC is 9 digits (an 11-digit number is a personal cédula).');
        }
        $r = self::sum([7, 9, 8, 6, 5, 4, 3, 2], $t) % 11;
        $expected = $r === 0 ? '2' : ($r === 1 ? '1' : (string) (11 - $r));
        if ($expected !== $t[8]) {
            return self::bad("Check digit should be {$expected}, not {$t[8]}.");
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => $t, 'kind' => 'RNC (taxpayer number)', 'note' => 'The taxpayer number the Dirección General de Impuestos Internos gives a Dominican legal entity.'];
    }

    public static function normalisePeRuc(mixed $input): ?string
    {
        $t = self::lbl($input, 'RUC');
        return self::is('/^20[0-9]{9}$/D', $t) ? $t : null;
    }

    public static function validatePeRuc(mixed $input): array
    {
        $t = self::normalisePeRuc($input);
        if ($t === null) {
            return self::bad('A Peruvian company RUC is 11 digits starting 20 (a RUC starting 10, 15 or 17 belongs to a natural person).');
        }
        $expected = (string) ((11 - (self::sum([5, 4, 3, 2, 7, 6, 5, 4, 3, 2], $t) % 11)) % 10);
        if ($expected !== $t[10]) {
            return self::bad("Check digit should be {$expected}, not {$t[10]}.");
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => $t, 'kind' => 'RUC (taxpayer number)', 'note' => 'The taxpayer number SUNAT gives a Peruvian legal entity.'];
    }

    /** Weights 2, 3, 4... from the right-most digit of the body. */
    private static function rightSum(string $body): int
    {
        $s = 0;
        for ($i = 0, $n = strlen($body); $i < $n; $i++) {
            $s += (int) $body[$n - 1 - $i] * ($i + 2);
        }
        return $s;
    }

    /** @return array{body:string,dv:string}|null */
    private static function gtParse(mixed $input): ?array
    {
        $t = self::lbl($input, 'NIT');
        if (preg_match('/^([0-9]{3,11})([0-9K])$/D', $t, $m) !== 1) {
            return null;
        }
        $body = ltrim($m[1], '0');
        return ['body' => $body === '' ? '0' : $body, 'dv' => $m[2]];
    }

    public static function normaliseGtNit(mixed $input): ?string
    {
        $p = self::gtParse($input);
        return $p ? "{$p['body']}-{$p['dv']}" : null;
    }

    public static function validateGtNit(mixed $input): array
    {
        $p = self::gtParse($input);
        if (!$p) {
            return self::bad('A NIT is 3 to 11 digits, a dash and the check digit (0 to 9 or K), written 10021019-8.');
        }
        $r = (11 - (self::rightSum($p['body']) % 11)) % 11;
        $expected = $r === 10 ? 'K' : (string) $r;
        if ($expected !== $p['dv']) {
            return self::bad("Check digit should be {$expected}, not {$p['dv']}.");
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => "{$p['body']}-{$p['dv']}", 'kind' => 'NIT (tax identification number)', 'note' => 'The tax number the Superintendencia de Administración Tributaria gives a Guatemalan taxpayer.'];
    }

    /** @return array{body:string,dv:string}|null */
    private static function pyParse(mixed $input): ?array
    {
        $t = self::lbl($input, 'RUC');
        return preg_match('/^(80[0-9]{6})([0-9])$/D', $t, $m) === 1 ? ['body' => $m[1], 'dv' => $m[2]] : null;
    }

    public static function normalisePyRuc(mixed $input): ?string
    {
        $p = self::pyParse($input);
        return $p ? "{$p['body']}-{$p['dv']}" : null;
    }

    public static function validatePyRuc(mixed $input): array
    {
        $p = self::pyParse($input);
        if (!$p) {
            return self::bad("A legal entity's RUC is 8 digits starting 80, a dash and the check digit, written 80028358-9.");
        }
        $r = self::rightSum($p['body']) % 11;
        $expected = (string) ($r > 1 ? 11 - $r : 0);
        if ($expected !== $p['dv']) {
            return self::bad("Check digit should be {$expected}, not {$p['dv']}.");
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => "{$p['body']}-{$p['dv']}", 'kind' => 'RUC (taxpayer number)', 'note' => 'The taxpayer number the DNIT gives a Paraguayan legal entity.'];
    }

    // ── Moldova, Bulgaria, Zambia, Tanzania, Georgia ────────────────────────
    private const MD_WEIGHTS = [7, 3, 1];

    public static function normaliseMdIdno(mixed $input): ?string
    {
        $d = self::strictDigits(self::jtrim(self::str($input)));
        return $d !== null && strlen($d) === 13 && str_starts_with($d, '10') ? $d : null;
    }

    public static function validateMdIdno(mixed $input): array
    {
        $d = self::normaliseMdIdno($input);
        if ($d === null) {
            $s = self::strictDigits(self::jtrim(self::str($input)));
            if ($s === null) {
                return self::bad('An IDNO is digits only: 13 for a company.');
            }
            if (strlen($s) === 13) {
                return self::bad('A company IDNO starts with 10; another 13-digit number is a personal number (IDNP) or not a company code.');
            }
            return self::bad('A company IDNO is 13 digits starting 10 (the older register entries have a shorter code or none and are not served).');
        }
        $c = 0;
        for ($i = 0; $i < 12; $i++) {
            $c += self::MD_WEIGHTS[$i % 3] * (int) $d[$i];
        }
        $c %= 10;
        if ($c !== (int) $d[12]) {
            return self::bad("Check digit should be {$c}, not {$d[12]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'IDNO (state identification number)',
            'note' => 'The number a company holds in the State Register of legal units of Moldova (Public Services Agency). There is no separate VAT number in the register.',
        ];
    }

    private static function plainDigits(mixed $input): string
    {
        return self::sub('/[\s.\-\/\x{A0}]/u', '', self::str($input));
    }

    public static function normaliseBgEik(mixed $input): ?string
    {
        $t = self::plainDigits($input);
        return self::is('/^[0-9]{9}$/D', $t) ? $t : null;
    }

    public static function validateBgEik(mixed $input): array
    {
        $t = self::normaliseBgEik($input);
        if ($t === null) {
            return self::bad('A Bulgarian EIK is 9 digits (10 digits is a personal number, 13 a branch).');
        }
        $r = self::sum([1, 2, 3, 4, 5, 6, 7, 8], $t) % 11;
        if ($r === 10) {
            $r = self::sum([3, 4, 5, 6, 7, 8, 9, 10], $t) % 11;
            if ($r === 10) {
                $r = 0;
            }
        }
        if ((string) $r !== $t[8]) {
            return self::bad("Check digit should be {$r}, not {$t[8]}.");
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => $t, 'kind' => 'EIK (BULSTAT)', 'note' => 'The identification number of a company in the Bulgarian commercial register.'];
    }

    public static function normaliseZmPacra(mixed $input): ?string
    {
        $t = self::plainDigits($input);
        return self::is('/^1[0-9]{11}$/D', $t) ? $t : null;
    }

    public static function validateZmPacra(mixed $input): array
    {
        $t = self::normaliseZmPacra($input);
        if ($t === null) {
            return self::bad('A Zambian PACRA company number is 12 digits starting 1 (a number starting 3 is a business name).');
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'formatOnly' => true, 'display' => $t, 'kind' => 'PACRA number', 'note' => 'The registration number PACRA gives a Zambian company; it has no check digit.'];
    }

    public static function normaliseTzBrela(mixed $input): ?string
    {
        $t = self::plainDigits($input);
        return self::is('/^([1-9][0-9]{2,4}|1[3-8][0-9]{7})$/D', $t) ? $t : null;
    }

    public static function validateTzBrela(mixed $input): array
    {
        $t = self::normaliseTzBrela($input);
        if ($t === null) {
            return self::bad('A Tanzanian BRELA company number is 3 to 5 digits, or 9 digits starting 13 to 18.');
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'formatOnly' => true, 'display' => $t, 'kind' => 'BRELA number', 'note' => 'The registration number BRELA gives a Tanzanian company; it has no check digit.'];
    }

    public static function normaliseGeCode(mixed $input): ?string
    {
        $t = self::plainDigits($input);
        return self::is('/^[0-9]{9}$/D', $t) ? $t : null;
    }

    public static function validateGeCode(mixed $input): array
    {
        $t = self::normaliseGeCode($input);
        if ($t === null) {
            return self::bad('A Georgian identification code is 9 digits (11 digits is a personal number).');
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'formatOnly' => true, 'display' => $t, 'kind' => 'Identification code', 'note' => 'The identification code of a legal entity in the Georgian register; it has no published check digit.'];
    }

    // ── LEI ─────────────────────────────────────────────────────────────────
    public static function normaliseLei(mixed $input): ?string
    {
        $t = self::up(self::sub('/[\s-]/u', '', self::str($input)));
        return self::is('/^[0-9A-Z]{18}[0-9]{2}$/D', $t) ? $t : null;
    }

    public static function validateLei(mixed $input): array
    {
        $t = self::normaliseLei($input);
        if ($t === null) {
            return self::bad('An LEI is 20 characters: 18 letters or digits and 2 check digits.');
        }
        $rem = 0;
        for ($i = 0; $i < 20; $i++) {
            $c = $t[$i];
            $isLetter = $c >= 'A';
            $rem = ($rem * ($isLetter ? 100 : 10) + ($isLetter ? ord($c) - 55 : (int) $c)) % 97;
        }
        if ($rem !== 1) {
            return self::bad('The LEI check digits (ISO 7064 MOD 97-10) do not match.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $t,
            'kind' => 'LEI (well-formed)',
            'note' => 'The LEI is the Legal Entity Identifier of the Global LEI System (ISO 17442). It identifies an entity that holds an LEI; it is not a company-register number.',
        ];
    }

    // ── Estonia ─────────────────────────────────────────────────────────────
    private static function eeCheckDigit(string $body): int
    {
        $s = self::sum([1, 2, 3, 4, 5, 6, 7], $body) % 11;
        if ($s === 10) {
            $s = self::sum([3, 4, 5, 6, 7, 8, 9], $body) % 11;
            if ($s === 10) {
                $s = 0;
            }
        }
        return $s;
    }

    public static function normaliseEeRegistryCode(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        return $d !== null && strlen($d) === 8 && str_contains('1789', $d[0]) ? $d : null;
    }

    public static function validateEeRegistryCode(mixed $input): array
    {
        $d = self::normaliseEeRegistryCode($input);
        if ($d === null) {
            $s = self::strictDigits($input);
            if ($s === null) {
                return self::bad('An Estonian registry code is digits only: exactly 8.');
            }
            if (strlen($s) === 8) {
                return self::bad('An Estonian registry code starts with 1, 7, 8 or 9.');
            }
            return self::bad('An Estonian registry code is exactly 8 digits.');
        }
        $expected = self::eeCheckDigit(substr($d, 0, 7));
        if ($expected !== (int) $d[7]) {
            return self::bad("Check digit should be {$expected}, not {$d[7]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'Registry code (registrikood)',
            'note' => 'The number a company, non-profit, foundation or public body holds in the Estonian e-Business Register. The VAT number (KMKR, EE plus 9 digits) is a separate number and cannot be derived from it.',
        ];
    }

    // ── Slovakia ────────────────────────────────────────────────────────────
    private const SK_WEIGHTS = [8, 7, 6, 5, 4, 3, 2];

    public static function normaliseSkIco(mixed $input): ?string
    {
        $d = self::strictDigits($input);
        return $d !== null && strlen($d) >= 6 && strlen($d) <= 8 ? str_pad($d, 8, '0', STR_PAD_LEFT) : null;
    }

    public static function validateSkIco(mixed $input): array
    {
        $d = self::normaliseSkIco($input);
        if ($d === null) {
            return self::bad(self::strictDigits($input) === null
                ? 'An IČO is digits only: 8 digits. Text such as "Neuvedené" (not stated) is not an IČO.'
                : 'An IČO is 8 digits (6 or 7 digits are read with leading zeros restored).');
        }
        $r = 11 - (self::sum(self::SK_WEIGHTS, $d) % 11);
        $expected = $r === 10 ? 0 : ($r === 11 ? 1 : $r);
        if ($expected === (int) $d[7]) {
            return [
                'ok' => true,
                'checkDigit' => 'ok',
                'display' => $d,
                'kind' => 'IČO (identifikačné číslo organizácie)',
                'note' => 'Registered in the Slovak Register of Legal Entities (RPO). The VAT number (DIČ / IČ DPH) is a separate number and cannot be derived from it.',
            ];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $d,
            'kind' => 'IČO (well-formed)',
            'note' => "The length is right, but the check digit should be {$expected}, not {$d[7]}. It is a guide, not a rule: some genuine IČO fail it, so this is a warning and not a rejection, and it does not confirm the entity exists.",
        ];
    }

    // ── Czech Republic ──────────────────────────────────────────────────────
    private const CZ_WEIGHTS = [8, 7, 6, 5, 4, 3, 2];

    private static function czStrip(mixed $input): string
    {
        return self::sub('/^CZ/i', '', self::jtrim(self::str($input)));
    }

    public static function normaliseCzIco(mixed $input): ?string
    {
        $d = self::strictDigits(self::czStrip($input));
        return $d !== null && strlen($d) >= 1 && strlen($d) <= 8 ? str_pad($d, 8, '0', STR_PAD_LEFT) : null;
    }

    public static function validateCzIco(mixed $input): array
    {
        $d = self::normaliseCzIco($input);
        if ($d === null) {
            return self::bad(self::strictDigits(self::czStrip($input)) === null
                ? 'An IČO is digits only (8 digits, an optional CZ prefix).'
                : 'An IČO is 8 digits (a shorter number is read with leading zeros restored; 9 or 10 digits is a birth number, not an IČO).');
        }
        $r = self::sum(self::CZ_WEIGHTS, $d) % 11;
        $expected = $r === 0 ? 1 : ($r === 1 ? 0 : 11 - $r);
        if ($d === '00000000') {
            return self::bad('00000000 is the register\'s placeholder for the old cooperatives without an IČO.');
        }
        if ($expected !== (int) $d[7]) {
            return [
                'ok' => true,
                'formatOnly' => true,
                'checkDigit' => 'advisory_bad',
                'display' => $d,
                'kind' => 'IČO (well-formed)',
                'note' => "The length is right, but the check digit should be {$expected}, not {$d[7]}. It is a guide, not a rule: some genuine IČO fail it, so this is a warning and not a rejection, and it does not confirm the entity exists.",
            ];
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'IČO (identifikační číslo osoby)',
            'note' => 'Registered in the Czech commercial register (Veřejný rejstřík). The VAT number (DIČ) is a separate number, assigned only to VAT payers, and cannot be derived from it.',
        ];
    }

    // ── Switzerland ─────────────────────────────────────────────────────────
    private const CH_WEIGHTS = [5, 4, 3, 2, 7, 6, 5, 4];
    private const CH_SUFFIX = '/[\s.\-]*(?:MWST|TVA|IVA|HR|VAT)$/u';

    private static function chCore(mixed $input): ?string
    {
        $t = self::sub(self::CH_SUFFIX, '', self::up(self::jtrim(self::str($input))));
        if (!str_starts_with($t, 'CHE')) {
            return null;
        }
        $rest = self::sub('/[\s.\-\/]/u', '', substr($t, 3));
        return self::is('/^[0-9]{9}$/D', $rest) && $rest !== '000000000' ? $rest : null;
    }

    public static function normaliseChUid(mixed $input): ?string
    {
        $c = self::chCore($input);
        return $c !== null ? "CHE{$c}" : null;
    }

    public static function validateChUid(mixed $input): array
    {
        $c = self::chCore($input);
        if ($c === null) {
            $t = self::up(self::jtrim(self::str($input)));
            if (!str_starts_with($t, 'CHE')) {
                return self::bad('A Swiss UID starts with CHE, followed by 9 digits (CHE-123.456.789).');
            }
            if (self::is('/^CHE[\s.\-]*0[0\s.\-]*$/Du', self::sub(self::CH_SUFFIX, '', $t))) {
                return self::bad('An all-zero number is not a UID.');
            }
            return self::bad('A Swiss UID is CHE followed by exactly 9 digits (CHE-123.456.789).');
        }
        $k = 11 - (self::sum(self::CH_WEIGHTS, $c) % 11);
        if ($k === 11) {
            $k = 0;
        }
        if ($k === 10) {
            return self::bad('Invalid: the mod-11 check gives 10, so no valid UID has these first eight digits.');
        }
        if ($k !== (int) $c[8]) {
            return self::bad("Check digit should be {$k}, not {$c[8]}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => "CHE{$c}",
            'kind' => 'UID (Unternehmens-Identifikationsnummer)',
            'note' => 'Issued by the Federal Statistical Office to every enterprise in Switzerland. The Swiss VAT number is the UID followed by MWST, TVA or IVA.',
        ];
    }

    // ── Romania ─────────────────────────────────────────────────────────────
    private const RO_KEY = [7, 5, 3, 2, 1, 7, 5, 3, 2];

    private static function roStrip(mixed $input): string
    {
        return self::sub('/^(?:RO|CUI|CIF)/', '', self::sub('/[\s.\-\/]/u', '', self::up(self::str($input))));
    }

    public static function normaliseRoCui(mixed $input): ?string
    {
        $t = self::roStrip($input);
        if (!self::is('/^[0-9]+$/D', $t) || strlen($t) === 13) {
            return null;
        }
        $d = self::sub('/^0+/', '', $t);
        return strlen($d) >= 2 && strlen($d) <= 10 ? $d : null;
    }

    public static function validateRoCui(mixed $input): array
    {
        $d = self::normaliseRoCui($input);
        if ($d === null) {
            $t = self::roStrip($input);
            if (!self::is('/^[0-9]+$/D', $t)) {
                return self::bad('A CUI is digits only (an RO prefix is allowed): 2 to 10 digits.');
            }
            if (strlen($t) === 13) {
                return self::bad('Thirteen digits is the shape of a personal identification number (CNP), which is not a company identifier.');
            }
            return self::bad('A CUI is 2 to 10 digits, not zero.');
        }
        $c = (self::sum(self::RO_KEY, str_pad(substr($d, 0, -1), 9, '0', STR_PAD_LEFT)) * 10) % 11;
        $expected = $c === 10 ? 0 : $c;
        $last = (int) substr($d, -1);
        if ($expected === $last) {
            return [
                'ok' => true,
                'checkDigit' => 'ok',
                'display' => $d,
                'kind' => 'CUI / CIF (cod unic de înregistrare)',
                'note' => 'Registered with the National Trade Register Office (ONRC). The Romanian VAT number is RO plus the CUI, for a company that is VAT-registered.',
            ];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $d,
            'kind' => 'CUI (well-formed)',
            'note' => "The length is right, but the check digit should be {$expected}, not {$last}. It is a guide, not a rule: a few genuine CUI fail it, so this is a warning and not a rejection, and it does not confirm the company exists.",
        ];
    }

    // ── Latvia ──────────────────────────────────────────────────────────────
    private const LV_WEIGHTS = [9, 1, 4, 8, 3, 10, 2, 5, 7, 6, 1];

    private static function lvStrip(mixed $input): string
    {
        $t = self::sub('/[\s.\-\/]/u', '', self::up(self::str($input)));
        return str_starts_with($t, 'LV') ? substr($t, 2) : $t;
    }

    public static function normaliseLvRegcode(mixed $input): ?string
    {
        $t = self::lvStrip($input);
        if (!self::is('/^[0-9]+$/D', $t) || strlen($t) > 11 || strlen($t) === 10) {
            return null;
        }
        if (strlen($t) === 11) {
            return (int) $t[0] >= 4 ? $t : null;
        }
        return (int) $t > 0 ? str_pad($t, 9, '0', STR_PAD_LEFT) : null;
    }

    public static function validateLvRegcode(mixed $input): array
    {
        $d = self::normaliseLvRegcode($input);
        if ($d === null) {
            $t = self::lvStrip($input);
            if (!self::is('/^[0-9]+$/D', $t)) {
                return self::bad('A Latvian registration number is digits only: 11 digits.');
            }
            if (strlen($t) === 11) {
                return self::bad('An 11-digit number starting 0 to 3 is the shape of a personal code, which is not a company identifier.');
            }
            return self::bad('A Latvian registration number is 11 digits (9 for the oldest codes).');
        }
        if (strlen($d) === 9) {
            return [
                'ok' => true,
                'formatOnly' => true,
                'checkDigit' => 'ok',
                'display' => $d,
                'kind' => 'Registration number (legacy 9-digit code)',
                'note' => 'Codes of the pre-1997 enterprise register carry no check digit, so this confirms the format only. The Latvian VAT number is never built from them.',
            ];
        }
        if (self::sum(self::LV_WEIGHTS, $d) % 11 !== 3) {
            return self::bad('Fails the mod-11 check (weights 9,1,4,8,3,10,2,5,7,6,1; the sum must leave 3).');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'Registration number (reģistrācijas numurs)',
            'note' => 'Issued by the Register of Enterprises (Uzņēmumu reģistrs). The Latvian VAT number is LV plus these 11 digits, for a company that is VAT-registered.',
        ];
    }

    // ── Cyprus ──────────────────────────────────────────────────────────────
    private const CY_TYPE_BASE = ['HE' => 0, 'AE' => 1, 'S' => 2, 'BN' => 3, 'EE' => 4];

    /** @return array{prefix:string,num:string}|null */
    private static function cyParse(mixed $input): ?array
    {
        $t = strtr(self::up(self::jtrim(self::str($input))), ['Η' => 'H', 'Ε' => 'E', 'Α' => 'A', 'Σ' => 'S', 'Β' => 'B']);
        if (preg_match('/^([A-Z]*)[\s.\-]*([0-9]+)$/Du', $t, $m) !== 1) {
            return null;
        }
        $prefix = $m[1] !== '' ? $m[1] : 'HE';
        if (!array_key_exists($prefix, self::CY_TYPE_BASE) || $m[2][0] === '0' || strlen($m[2]) > 9) {
            return null;
        }
        return ['prefix' => $prefix, 'num' => $m[2]];
    }

    public static function normaliseCyNumber(mixed $input): ?string
    {
        $p = self::cyParse($input);
        return $p && ($p['prefix'] === 'HE' || $p['prefix'] === 'AE') ? $p['prefix'] . $p['num'] : null;
    }

    public static function validateCyNumber(mixed $input): array
    {
        $display = self::normaliseCyNumber($input);
        if ($display === null) {
            if (self::cyParse($input)) {
                return self::bad('Only company (HE) and overseas company (AE) numbers are served; partnerships, old partnerships and trade names are not.');
            }
            return self::bad('A Cypriot registration number is a prefix (HE or AE) and a number of up to 9 digits without leading zeros, e.g. HE165.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'formatOnly' => true,
            'display' => $display,
            'kind' => 'Registration number (well-formed)',
            'note' => 'Cypriot registration numbers carry no check digit, so this confirms the shape only. The Cypriot VAT number is a separate number and cannot be derived from it.',
        ];
    }

    // ── Malta ───────────────────────────────────────────────────────────────
    /** @return array{prefix:string,num:string}|null */
    private static function mtParse(mixed $input): ?array
    {
        $s = self::sub('/\s+/u', ' ', self::up(self::jtrim(self::str($input))));
        if (preg_match('/^(?:MT\s*)?(P\s*COMM|EEIG|OC|SV|SE|P|C)\s*[-\/]?\s*0*([1-9][0-9]{0,6})$/Du', $s, $m) !== 1) {
            return null;
        }
        return ['prefix' => preg_replace('/^PCOMM/', 'P COMM', self::sub('/\s+/u', '', $m[1])) ?? '', 'num' => $m[2]];
    }

    public static function normaliseMtNumber(mixed $input): ?string
    {
        $p = self::mtParse($input);
        return $p && in_array($p['prefix'], ['C', 'P', 'P COMM', 'SE'], true) ? "{$p['prefix']} {$p['num']}" : null;
    }

    public static function validateMtNumber(mixed $input): array
    {
        $display = self::normaliseMtNumber($input);
        if ($display === null) {
            if (self::mtParse($input)) {
                return self::bad('Only companies (C), partnerships (P) and Societas Europea (SE) are served; SICAVs, overseas companies and European Economic Interest Groupings are not.');
            }
            return self::bad('A Maltese registration number is a prefix (C, P or SE) and a number of up to 7 digits without leading zeros, e.g. C 51037.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'formatOnly' => true,
            'display' => $display,
            'kind' => 'Registration number (well-formed)',
            'note' => 'Maltese registration numbers carry no published check digit, so this confirms the shape only. The Maltese VAT number is a separate number and cannot be derived from it.',
        ];
    }

    // ── Austria ─────────────────────────────────────────────────────────────
    private const AT_LETTERS = 'abdfghikmpstvwxyz';

    /** @return array{n:int,letter:string}|null */
    private static function atParse(mixed $input): ?array
    {
        if (preg_match('/^(?:FN)?([0-9]+)([A-Z]?)$/D', self::sub('/[\s.\-\/]/u', '', self::up(self::str($input))), $m) !== 1) {
            return null;
        }
        $n = (int) $m[1];
        return $n >= 1 && $n <= 999999 ? ['n' => $n, 'letter' => strtolower($m[2])] : null;
    }

    public static function normaliseAtFn(mixed $input): ?string
    {
        $p = self::atParse($input);
        return $p ? $p['n'] . ($p['letter'] !== '' ? $p['letter'] : self::AT_LETTERS[$p['n'] % 17]) : null;
    }

    public static function validateAtFn(mixed $input): array
    {
        $p = self::atParse($input);
        if (!$p) {
            return self::bad('A Firmenbuchnummer is 1 to 6 digits and a check letter, written 58468h (FN 58468 h).');
        }
        $expected = self::AT_LETTERS[$p['n'] % 17];
        if ($p['letter'] !== '' && $p['letter'] !== $expected) {
            return self::bad("Check letter should be {$expected}, not {$p['letter']}.");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $p['n'] . $expected,
            'kind' => 'Firmenbuchnummer (FN)',
            'note' => 'The number a company holds in the Austrian commercial register (Firmenbuch). The VAT number (UID, ATU plus 8 digits) is a separate number and cannot be derived from it.',
        ];
    }

    // ── United States ───────────────────────────────────────────────────────
    public static function normaliseUsNumber(mixed $input): ?string
    {
        $t = self::jtrim(self::str($input));
        if (preg_match('/^CIK[\s\-.:]*([0-9]{1,10})$/iDu', $t, $m) === 1) {
            return 'CIK-' . str_pad($m[1], 10, '0', STR_PAD_LEFT);
        }
        if (preg_match('/^LEI[\s\-.:]*([0-9A-Za-z]{20})$/iDu', $t, $m) === 1) {
            return 'LEI-' . strtoupper($m[1]);
        }
        if (preg_match('/^([A-Za-z]{2})[\s\-.:]*([0-9A-Za-z][0-9A-Za-z\-.\/]{0,39})$/Du', $t, $m) === 1 && !in_array(strtoupper($m[1]), ['CI', 'LE'], true)) {
            return strtoupper($m[1]) . '-' . $m[2];
        }
        return null;
    }

    public static function validateUsNumber(mixed $input): array
    {
        $display = self::normaliseUsNumber($input);
        if ($display === null) {
            return self::bad('A US company number is the state and the register number (NY-4424185), CIK- and up to 10 digits, or LEI- and 20 characters.');
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'formatOnly' => true,
            'display' => $display,
            'kind' => 'US company number (well-formed)',
            'note' => 'US registers publish no check digit, so this confirms the shape only. There is no US VAT number.',
        ];
    }

    // ── Israel ──────────────────────────────────────────────────────────────
    public static function normaliseIlCompanyNumber(mixed $input): ?string
    {
        $t = self::sub('/^(?:חפ|HP)/u', '', self::sub('/[\s.\-\/]/u', '', self::up(self::str($input))));
        return self::is('/^5[126][0-9]{7}$/D', $t) ? $t : null;
    }

    public static function validateIlCompanyNumber(mixed $input): array
    {
        $d = self::normaliseIlCompanyNumber($input);
        if ($d === null) {
            $t = self::sub('/[\s.\-\/]/u', '', self::str($input));
            if (self::is('/^[0-9]{9}$/D', $t)) {
                return self::bad('An Israeli company number starts 51, 52 or 56; other 9-digit numbers are personal IDs or other registers.');
            }
            return self::bad('An Israeli company number is 9 digits starting 51, 52 or 56 (written 51-000001-1; ח.פ. in front is allowed).');
        }
        $sum = 0;
        for ($i = 0; $i < 9; $i++) {
            $p = (int) $d[$i] * ($i % 2 === 0 ? 1 : 2);
            $sum += $p > 9 ? $p - 9 : $p;
        }
        if ($sum % 10 === 0) {
            return [
                'ok' => true,
                'checkDigit' => 'ok',
                'display' => $d,
                'kind' => 'Company number (ח.פ.)',
                'note' => 'Issued by the Israeli Corporations Authority. Israel has no VAT number derived from it.',
            ];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $d,
            'kind' => 'Company number (well-formed)',
            'note' => 'The shape is right, but the check digit does not match. It is a guide, not a rule: a registered number fails it, so this is a warning and not a rejection.',
        ];
    }

    // ── Lithuania ───────────────────────────────────────────────────────────
    public static function normaliseLtCode(mixed $input): ?string
    {
        $t = self::sub('/[\s.\-\/]/u', '', self::up(self::str($input)));
        return self::is('/^[0-9]{9}$/D', $t) && (int) $t > 0 ? $t : null;
    }

    public static function validateLtCode(mixed $input): array
    {
        $d = self::normaliseLtCode($input);
        if ($d === null) {
            $t = self::sub('/[\s.\-\/]/u', '', self::up(self::str($input)));
            if (self::is('/^LT[0-9]{9}([0-9]{3})?$/D', $t)) {
                return self::bad('LT followed by 9 or 12 digits is a VAT number, not the company code. The company code is 9 digits.');
            }
            return self::bad('A Lithuanian company code is exactly 9 digits.');
        }
        $c = self::sum([1, 2, 3, 4, 5, 6, 7, 8], $d) % 11;
        if ($c === 10) {
            $c = self::sum([3, 4, 5, 6, 7, 8, 9, 1], $d) % 11;
            if ($c === 10) {
                $c = 0;
            }
        }
        if ($c !== (int) $d[8]) {
            return self::bad("Fails the check digit (it should be {$c}).");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'Juridinio asmens kodas',
            'note' => 'Issued by the Register of Legal Entities (JAR). The Lithuanian VAT number is issued by the tax authority and cannot be derived from it.',
        ];
    }

    // ── Japan ───────────────────────────────────────────────────────────────
    public static function normaliseJpCorporateNumber(mixed $input): ?string
    {
        $t = self::up(self::sub('/[\s.\-\/\x{2010}-\x{2015}\x{2212}\x{FF0D}]/u', '', self::nfkc(self::str($input))));
        if (str_starts_with($t, 'T')) {
            $t = substr($t, 1);
        }
        return self::is('/^[0-9]{13}$/D', $t) && $t[0] !== '0' ? $t : null;
    }

    public static function validateJpCorporateNumber(mixed $input): array
    {
        $d = self::normaliseJpCorporateNumber($input);
        if ($d === null) {
            return self::bad('A Japanese corporate number is 13 digits (a T in front is the invoice registration number). The 12-digit base alone is not a corporate number.');
        }
        $base = array_map('intval', str_split(strrev(substr($d, 1))));
        $s = 0;
        foreach ($base as $i => $x) {
            $s += $x * ($i % 2 === 0 ? 1 : 2);
        }
        $check = 9 - ($s % 9);
        if ($check !== (int) $d[0]) {
            return self::bad("Fails the check digit (the first digit should be {$check}).");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $d,
            'kind' => 'Corporate number (法人番号)',
            'note' => 'Assigned by the National Tax Agency. The qualified-invoice (T) number is not in the register data, so no VAT number is derived.',
        ];
    }

    // ── Australia ───────────────────────────────────────────────────────────
    /** @return array{prefix:string,digits:string}|null */
    private static function auSplit(mixed $input): ?array
    {
        $t = self::sub('/[\s.\-\/]/u', '', self::up(self::str($input)));
        $prefix = preg_match('/^(?:ACN|ARBN|ABN)/', $t, $m) === 1 ? $m[0] : '';
        $d = substr($t, strlen($prefix));
        return self::is('/^[0-9]+$/D', $d) ? ['prefix' => $prefix, 'digits' => $d] : null;
    }

    public static function normaliseAuAcn(mixed $input): ?string
    {
        $p = self::auSplit($input);
        if (!$p || $p['prefix'] === 'ABN' || strlen($p['digits']) > 9) {
            return null;
        }
        $d = str_pad($p['digits'], 9, '0', STR_PAD_LEFT);
        return (int) $d > 0 ? substr($d, 0, 3) . ' ' . substr($d, 3, 3) . ' ' . substr($d, 6) : null;
    }

    public static function validateAuAcn(mixed $input): array
    {
        $display = self::normaliseAuAcn($input);
        if ($display === null) {
            $p = self::auSplit($input);
            if ($p && strlen($p['digits']) === 11) {
                return self::bad('An 11-digit number is an ABN, not an ACN or ARBN.');
            }
            return self::bad('An ACN or ARBN is 9 digits (written 004 028 077).');
        }
        $d = str_replace(' ', '', $display);
        $check = (10 - (self::sum([8, 7, 6, 5, 4, 3, 2, 1], $d) % 10)) % 10;
        if ($check !== (int) $d[8]) {
            return self::bad("Fails the check digit (it should be {$check}).");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $display,
            'kind' => 'ACN / ARBN',
            'note' => 'Issued by ASIC. The ABN (11 digits, from the Australian Business Register) is a separate number; it is searched with abn= and is the GST number.',
        ];
    }

    public static function normaliseAuAbn(mixed $input): ?string
    {
        $p = self::auSplit($input);
        return $p && ($p['prefix'] === '' || $p['prefix'] === 'ABN') && strlen($p['digits']) === 11 ? $p['digits'] : null;
    }

    public static function validateAuAbn(mixed $input): array
    {
        $d = self::normaliseAuAbn($input);
        if ($d === null) {
            return self::bad('An ABN is 11 digits.');
        }
        $dg = array_map('intval', str_split($d));
        $dg[0] -= 1;
        $w = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
        $s = 0;
        foreach ($dg as $i => $x) {
            $s += $x * $w[$i];
        }
        if ($s % 89 !== 0) {
            return self::bad('Fails the ABN check (the weighted sum must divide by 89).');
        }
        return ['ok' => true, 'checkDigit' => 'ok', 'display' => $d, 'kind' => 'ABN', 'note' => 'The Australian Business Number. It is the GST number while the business is registered for GST.'];
    }

    // ── Canada ──────────────────────────────────────────────────────────────
    private static function caDigits(mixed $input): ?string
    {
        $c = self::sub('/[\s.\-\/]/u', '', self::sub('/^#+/', '', self::jtrim(self::str($input))));
        if (!self::is('/^[0-9]+$/D', $c) || strlen($c) > 8 || (int) $c === 0) {
            return null;
        }
        $d = (string) (int) $c;
        return strlen($d) >= 2 ? $d : null;
    }

    public static function normaliseCaCorporationNumber(mixed $input): ?string
    {
        $d = self::caDigits($input);
        return $d !== null ? substr($d, 0, -1) . '-' . substr($d, -1) : null;
    }

    public static function validateCaCorporationNumber(mixed $input): array
    {
        $display = self::normaliseCaCorporationNumber($input);
        if ($display === null) {
            if (self::is('/^[0-9]{9}$/D', self::sub('/[\s.\-\/]/u', '', self::str($input)))) {
                return self::bad('Nine digits is a Business Number, not a corporation number (a corporation number has 2 to 8 digits).');
            }
            return self::bad('A federal corporation number is 2 to 8 digits, written 426160-7.');
        }
        $d = (string) self::caDigits($input);
        $body = str_pad(substr(substr($d, 0, -1), -6), 6, '0', STR_PAD_LEFT);
        $r = 11 - (self::sum([7, 6, 5, 4, 3, 2], $body) % 11);
        if ((int) substr($d, -1) === ($r === 11 ? 1 : ($r === 10 ? 0 : $r))) {
            return ['ok' => true, 'checkDigit' => 'ok', 'display' => $display, 'kind' => 'Corporation number', 'note' => 'Issued by Corporations Canada for federal corporations. Canada has no VAT number in the register data.'];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $display,
            'kind' => 'Corporation number (well-formed)',
            'note' => 'The shape is right, but the check digit does not match the pattern seen in the register. It is inferred, not documented, so this is a warning and not a rejection.',
        ];
    }

    // ── Singapore ───────────────────────────────────────────────────────────
    private const SG_LOCAL_W = [10, 8, 6, 4, 9, 7, 5, 3, 1];
    private const SG_LOCAL_L = 'ZKCMDNERGWH';
    private const SG_OTHER_W = [4, 3, 5, 3, 10, 2, 2, 5, 7];
    private const SG_OTHER_L = 'ABCDEFGHJKL';
    private const SG_ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ';

    /** @return array{family:int,body:string,letter:string,expected:?string}|null */
    private static function sgParse(mixed $input): ?array
    {
        $t = self::sub('/[\s.\-\/]/u', '', self::up(self::str($input)));
        if (preg_match('/^([0-9]{9}|[0-9]{8}|[TSR][0-9]{2}[A-Z]{2}[0-9]{4})([A-Z])$/D', $t, $m) !== 1) {
            return null;
        }
        $body = $m[1];
        if (self::is('/^[TSR]/', $body)) {
            if (!str_contains(self::SG_ALPHA, $body[3]) || !str_contains(self::SG_ALPHA, $body[4])) {
                return null;
            }
            $s = 0;
            for ($i = 0; $i < 9; $i++) {
                $c = $body[$i];
                $v = ctype_digit($c) ? (int) $c : strpos(self::SG_ALPHA, $c) + 1;
                $s += $v * self::SG_OTHER_W[$i];
            }
            return ['family' => 3, 'body' => $body, 'letter' => $m[2], 'expected' => self::SG_OTHER_L[$s % 11]];
        }
        if (strlen($body) === 9) {
            $s = 0;
            for ($i = 0; $i < 9; $i++) {
                $s += (int) $body[$i] * self::SG_LOCAL_W[$i];
            }
            return ['family' => 1, 'body' => $body, 'letter' => $m[2], 'expected' => self::SG_LOCAL_L[$s % 11]];
        }
        return ['family' => 2, 'body' => $body, 'letter' => $m[2], 'expected' => null];
    }

    public static function normaliseSgUen(mixed $input): ?string
    {
        $p = self::sgParse($input);
        return $p && $p['family'] !== 2 && $p['expected'] === $p['letter'] ? $p['body'] . $p['letter'] : null;
    }

    public static function validateSgUen(mixed $input): array
    {
        $p = self::sgParse($input);
        if (!$p) {
            return self::bad('A Singapore UEN is 9 digits and a letter (200817984R), or T, S or R, two digits, two letters, four digits and a letter (T08LL1267L).');
        }
        if ($p['family'] === 2) {
            return self::bad('An 8-digit UEN is a business registration (sole proprietorship or partnership), which is not in the company register data.');
        }
        if ($p['expected'] !== $p['letter']) {
            return self::bad("Fails the check letter (it should be {$p['expected']}).");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $p['body'] . $p['letter'],
            'kind' => 'UEN (unique entity number)',
            'note' => 'Issued by ACRA. Singapore has no VAT (GST) number in the register data.',
        ];
    }

    // ── Taiwan ──────────────────────────────────────────────────────────────
    private const TW_WEIGHTS = [1, 2, 1, 2, 1, 2, 4, 1];

    public static function normaliseTwUbn(mixed $input): ?string
    {
        $t = self::sub('/^TW/', '', self::up(self::sub('/[\s.\-\/]/u', '', self::nfkc(self::str($input)))));
        if (strlen($t) === 7) {
            $t = '0' . $t;
        }
        return self::is('/^[0-9]{8}$/D', $t) && (int) $t > 0 ? $t : null;
    }

    public static function validateTwUbn(mixed $input): array
    {
        $d = self::normaliseTwUbn($input);
        if ($d === null) {
            return self::bad('A Taiwanese unified business number is 8 digits (22099131); TW in front and full-width digits are read.');
        }
        $total = 0;
        for ($i = 0; $i < 8; $i++) {
            $p = (int) $d[$i] * self::TW_WEIGHTS[$i];
            $total += intdiv($p, 10) + ($p % 10);
        }
        if ($total % 5 === 0 || ($d[6] === '7' && ($total + 1) % 5 === 0)) {
            return [
                'ok' => true,
                'checkDigit' => 'ok',
                'display' => $d,
                'kind' => 'Unified business number (統一編號)',
                'note' => 'Issued by the Ministry of Finance and used by the Ministry of Economic Affairs. It is also the VAT number of a company in the tax file.',
            ];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $d,
            'kind' => 'Unified business number (well-formed)',
            'note' => 'The shape is right, but the check digit fails both the pre-2023 and the current rule. Some old dissolved numbers do too, so this is a warning and not a rejection.',
        ];
    }

    // ── Hong Kong ───────────────────────────────────────────────────────────
    private const HK_WEIGHTS = [4, 3, 6, 9, 8, 1, 4, 7];

    public static function normaliseHkBrn(mixed $input): ?string
    {
        $t = self::sub('/[\s.\-\/]/u', '', self::up(self::str($input)));
        if (str_starts_with($t, 'C')) {
            $d = substr($t, 1);
            return self::is('/^[0-9]+$/D', $d) && strlen($d) <= 7 && (int) $d > 0 ? 'C' . str_pad($d, 7, '0', STR_PAD_LEFT) : null;
        }
        if (!self::is('/^[0-9]+$/D', $t)) {
            return null;
        }
        $u = strlen($t) === 11 ? substr($t, 0, 8) : $t;
        return strlen($u) <= 8 && (int) $u > 0 ? str_pad($u, 8, '0', STR_PAD_LEFT) : null;
    }

    public static function validateHkBrn(mixed $input): array
    {
        $n = self::normaliseHkBrn($input);
        if ($n === null) {
            return self::bad('A Hong Kong Business Registration number is 8 digits (00005571) or C and 7 digits (C1572528).');
        }
        if (str_starts_with($n, 'C')) {
            return ['ok' => true, 'checkDigit' => 'ok', 'formatOnly' => true, 'display' => $n, 'kind' => 'Company registration number (C form)', 'note' => 'The CR number of an older company with no Business Registration number; it has no check digit.'];
        }
        if (self::sum(self::HK_WEIGHTS, $n) % 10 === 0) {
            return ['ok' => true, 'checkDigit' => 'ok', 'display' => $n, 'kind' => 'Business Registration number (BRN)', 'note' => 'Issued by the Inland Revenue Department. Hong Kong has no VAT or GST.'];
        }
        return [
            'ok' => true,
            'formatOnly' => true,
            'checkDigit' => 'advisory_bad',
            'display' => $n,
            'kind' => 'Business Registration number (well-formed)',
            'note' => 'The shape is right, but the check digit does not match the pattern seen in the register. The rule is empirical, not published, so this is a warning and not a rejection.',
        ];
    }

    // ── Colombia ────────────────────────────────────────────────────────────
    private const CO_WEIGHTS = [3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71];

    private static function coText(mixed $input): string
    {
        return self::sub('/^NIT/', '', self::sub('/[\s.\-\/]/u', '', self::up(self::str($input))));
    }

    private static function coDv(string $nit9): int
    {
        $r = 0;
        $rev = strrev($nit9);
        for ($i = 0; $i < strlen($rev); $i++) {
            $r += (int) $rev[$i] * self::CO_WEIGHTS[$i];
        }
        $r %= 11;
        return $r < 2 ? $r : 11 - $r;
    }

    /** @return array{nit:string,dv:?string}|null */
    private static function coParse(mixed $input): ?array
    {
        $t = self::coText($input);
        if (!self::is('/^[0-9]+$/D', $t) || (strlen($t) !== 9 && strlen($t) !== 10) || !str_contains('89', $t[0])) {
            return null;
        }
        return ['nit' => substr($t, 0, 9), 'dv' => strlen($t) === 10 ? $t[9] : null];
    }

    public static function normaliseCoNit(mixed $input): ?string
    {
        $p = self::coParse($input);
        return $p ? $p['nit'] . '-' . ($p['dv'] ?? self::coDv($p['nit'])) : null;
    }

    public static function validateCoNit(mixed $input): array
    {
        $p = self::coParse($input);
        if (!$p) {
            if (self::is('/^[0-9]{9,10}$/D', self::coText($input))) {
                return self::bad('A NIT starting 1 to 7 is a personal number (cedula), not a company.');
            }
            return self::bad('A Colombian NIT is 9 digits starting 8 or 9, with its check digit after a hyphen (900843898-9).');
        }
        $dv = self::coDv($p['nit']);
        if ($p['dv'] !== null && (int) $p['dv'] !== $dv) {
            return self::bad("Fails the check digit (it should be {$dv}).");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => "{$p['nit']}-{$dv}",
            'kind' => 'NIT (Número de Identificación Tributaria)',
            'note' => 'Issued by the DIAN. Colombia has no public VAT number format; nothing is derived from the NIT.',
        ];
    }

    // ── Brazil ──────────────────────────────────────────────────────────────
    private const BR_W1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    private const BR_W2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];

    private static function brClean(mixed $input): ?string
    {
        $t = self::sub('/[\s.\-\/]/u', '', self::str($input));
        if (preg_match('/[^\x00-\x7f]/', $t) === 1) {
            return null;
        }
        $u = strtoupper($t);
        return self::is('/^[0-9A-Z]{12}[0-9]{2}$/D', $u) ? $u : null;
    }

    private static function brDv(string $body): int
    {
        $w = strlen($body) === 12 ? self::BR_W1 : self::BR_W2;
        $r = 0;
        for ($i = 0; $i < strlen($body); $i++) {
            $r += (ord($body[$i]) - 48) * $w[$i];
        }
        $r %= 11;
        return $r < 2 ? 0 : 11 - $r;
    }

    public static function normaliseBrCnpj(mixed $input): ?string
    {
        return self::brClean($input);
    }

    public static function validateBrCnpj(mixed $input): array
    {
        $t = self::brClean($input);
        if ($t === null) {
            if (self::is('/^[0-9]{11}$/D', self::sub('/[\s.\-\/]/u', '', self::str($input)))) {
                return self::bad('Eleven digits is a CPF, a personal number, not a company CNPJ.');
            }
            return self::bad('A CNPJ is 14 characters: 8 for the root, 4 for the order and 2 check digits (written 33.000.167/0001-01).');
        }
        if (strlen(count_chars($t, 3)) === 1) {
            return self::bad('A CNPJ made of one repeated character is not issued.');
        }
        $d1 = self::brDv(substr($t, 0, 12));
        $d2 = self::brDv(substr($t, 0, 12) . $d1);
        if (substr($t, 12) !== "{$d1}{$d2}") {
            return self::bad("Fails the check digits (they should be {$d1}{$d2}).");
        }
        return [
            'ok' => true,
            'checkDigit' => 'ok',
            'display' => $t,
            'kind' => 'CNPJ',
            'note' => 'Issued by the Receita Federal. The first eight characters are the root shared by a company and its branches. Brazil has no VAT number tied to the CNPJ.',
        ];
    }

    // ── Surface-id base ─────────────────────────────────────────────────────
    private static function sgRawId(mixed $companyNumber): ?int
    {
        $p = self::sgParse($companyNumber);
        if (!$p || $p['family'] === 2 || $p['expected'] !== $p['letter']) {
            return null;
        }
        if ($p['family'] === 1) {
            return 10000000000 + (int) $p['body'];
        }
        $b = $p['body'];
        $n = (strpos('TSR', $b[0]) * 100 + (int) substr($b, 1, 2)) * 24 + strpos(self::SG_ALPHA, $b[3]);
        return 30000000000 + ($n * 24 + strpos(self::SG_ALPHA, $b[4])) * 10000 + (int) substr($b, 5);
    }

    /** The surface-id base: the register number's digits as an integer (see the npm package for the per-country exceptions). */
    public static function rawId(mixed $companyNumber, mixed $cc = null): int|float|null
    {
        $up = self::up(self::str($cc));
        if ($up === 'CY') {
            $p = self::cyParse($companyNumber);
            return $p ? self::CY_TYPE_BASE[$p['prefix']] * 1000000000 + (int) $p['num'] : null;
        }
        $d = self::digits($companyNumber);
        if ($up === 'JP') {
            return strlen($d) === 13 ? (int) substr($d, 1) : null;
        }
        if ($up === 'SG') {
            return self::sgRawId($companyNumber);
        }
        if ($up === 'HK') {
            $n = self::normaliseHkBrn($companyNumber);
            return $n === null ? null : (str_starts_with($n, 'C') ? 100000000 + (int) substr($n, 1) : (int) $n);
        }
        if ($up === 'CO') {
            $p = self::coParse($companyNumber);
            return $p ? (int) $p['nit'] : null;
        }
        if ($up === 'BR') {
            $t = self::brClean($companyNumber);
            return $t !== null && self::is('/^[0-9]{8}/', $t) ? (int) substr($t, 0, 8) : null;
        }
        if ($up === 'EC') {
            $n = self::normaliseEcRuc($companyNumber);
            return $n !== null ? (int) substr($n, 0, 10) : null;
        }
        if ($up === 'CL') {
            $p = self::clParse($companyNumber);
            return $p ? (int) $p['body'] : null;
        }
        if ($up === 'GT' || $up === 'PY') {
            $p = $up === 'GT' ? self::gtParse($companyNumber) : self::pyParse($companyNumber);
            return $p ? (int) $p['body'] : null;
        }
        if ($up === 'BG' || $up === 'ZM' || $up === 'TZ' || $up === 'GE') {
            $n = match ($up) {
                'BG' => self::normaliseBgEik($companyNumber),
                'ZM' => self::normaliseZmPacra($companyNumber),
                'TZ' => self::normaliseTzBrela($companyNumber),
                default => self::normaliseGeCode($companyNumber),
            };
            return $n !== null ? (int) $n : null;
        }
        if ($up === 'MD') {
            $n = self::normaliseMdIdno($companyNumber);
            return $n !== null ? (int) substr($n, 0, 12) : null;
        }
        return $d === '' ? null : $d + 0;
    }

    // ── EU VAT ──────────────────────────────────────────────────────────────
    private const VAT_PATTERNS = [
        'AT' => '/^U[0-9]{8}$/D', 'BE' => '/^[01][0-9]{9}$/D', 'BG' => '/^[0-9]{9,10}$/D', 'CY' => '/^[0-9]{8}[A-Z]$/D',
        'CZ' => '/^[0-9]{8,10}$/D', 'DE' => '/^[0-9]{9}$/D', 'DK' => '/^[0-9]{8}$/D', 'EE' => '/^[0-9]{9}$/D',
        'EL' => '/^[0-9]{9}$/D', 'ES' => '/^[A-Z0-9][0-9]{7}[A-Z0-9]$/D', 'FI' => '/^[0-9]{8}$/D', 'FR' => '/^[A-Z0-9]{2}[0-9]{9}$/D',
        'HR' => '/^[0-9]{11}$/D', 'HU' => '/^[0-9]{8}$/D', 'IE' => '/^([0-9]{7}[A-Z]{1,2}|[0-9][A-Z][0-9]{5}[A-Z])$/D',
        'IT' => '/^[0-9]{11}$/D', 'LT' => '/^([0-9]{9}|[0-9]{12})$/D', 'LU' => '/^[0-9]{8}$/D', 'LV' => '/^[0-9]{11}$/D',
        'MT' => '/^[0-9]{8}$/D', 'NL' => '/^[0-9]{9}B[0-9]{2}$/D', 'PL' => '/^[0-9]{10}$/D', 'PT' => '/^[0-9]{9}$/D',
        'RO' => '/^[0-9]{2,10}$/D', 'SE' => '/^[0-9]{10}01$/D', 'SI' => '/^[0-9]{8}$/D', 'SK' => '/^[0-9]{10}$/D',
        'XI' => '/^([0-9]{9}|[0-9]{12}|(GD|HA)[0-9]{3})$/D',
    ];

    public static function validateEuVat(mixed $input): array
    {
        $v = self::clean($input);
        $cc = mb_substr($v, 0, 2, 'UTF-8');
        $rest = mb_substr($v, 2, null, 'UTF-8');
        if (!isset(self::VAT_PATTERNS[$cc])) {
            return ['ok' => false, 'reason' => "\"{$cc}\" is not an EU VAT country prefix. Use the 2-letter code (Greece is EL, not GR; Northern Ireland is XI)."];
        }
        if (!self::is(self::VAT_PATTERNS[$cc], $rest)) {
            return ['ok' => false, 'reason' => "Does not match the {$cc} VAT number structure."];
        }
        $deeper = null;
        if ($cc === 'ES') {
            $deeper = self::validateEsNif($rest);
        }
        if ($cc === 'PL') {
            $deeper = self::validatePlNip($rest);
        }
        if ($cc === 'FR' && self::is('/^[0-9]{9}$/D', substr($rest, 2))) {
            $deeper = self::validateFrSiren(substr($rest, 2));
        }
        if ($cc === 'FI') {
            $deeper = self::validateFiYtunnus($rest);
        }
        if ($cc === 'SE') {
            $deeper = self::luhnOk(substr($rest, 0, 10)) ? ['ok' => true] : ['ok' => false, 'reason' => 'Fails the Luhn check digit.'];
        }
        if ($cc === 'BE') {
            $deeper = self::validateBeEnterprise($rest);
        }
        if ($cc === 'HR') {
            $deeper = self::validateHrOib($rest);
        }
        if ($cc === 'DK') {
            $deeper = self::validateDkCvr($rest);
        }
        if ($deeper !== null && !$deeper['ok']) {
            return ['ok' => false, 'reason' => "Structure is right for {$cc}, but the national check digit fails: {$deeper['reason']}"];
        }
        return [
            'ok' => true,
            'kind' => "EU VAT number ({$cc}, well-formed)",
            'note' => 'Structure is valid. Whether it is REGISTERED and active can only be confirmed against VIES, which requires a server-side call.'
                . (($deeper['checkDigit'] ?? null) === 'advisory_bad' ? ' The Danish mod-11 check digit does not match; some genuine numbers fail it, so treat that as a warning.' : ''),
            'formatOnly' => true,
        ];
    }

    /** The registry's company_number recovered from an EU VAT number, or null. */
    public static function vatToCompanyNumber(mixed $cc, mixed $vat): ?string
    {
        $code = self::up(self::str($cc));
        if ($code === 'CH') {
            return self::normaliseChUid($vat);
        }
        if (in_array($code, ['EE', 'SK', 'US', 'CY', 'AT', 'LT', 'AU', 'CA', 'JP', 'IL', 'SG', 'HK', 'CO', 'BR', 'TW', 'EC', 'CL', 'MD'], true)) {
            return null;
        }
        $v = self::clean($vat);
        if (!str_starts_with($v, $code)) {
            return null;
        }
        $rest = mb_substr($v, mb_strlen($code, 'UTF-8'), null, 'UTF-8');
        if (!self::is('/^[0-9]+$/D', $rest)) {
            return null;
        }
        $n = strlen($rest);
        return match ($code) {
            'FI' => $n === 8 ? self::normaliseFiYtunnus($rest) : null,
            'SE' => $n === 12 && str_ends_with($rest, '01') ? self::normaliseSeOrgnr(substr($rest, 0, 10)) : null,
            'BE' => $n === 10 ? self::normaliseBeEnterprise($rest) : null,
            'DK' => $n === 8 ? self::normaliseDkCvr($rest) : null,
            'HR' => $n === 11 ? $rest : null,
            'RO' => $n >= 2 && $n <= 10 ? self::normaliseRoCui($rest) : null,
            'LV' => $n === 11 ? self::normaliseLvRegcode($rest) : null,
            'CZ' => $n === 8 && self::validateCzIco($rest)['ok'] ? $rest : null,
            default => null,
        };
    }

    // ── Registry of validators, validate(), autoDetect() ────────────────────
    /** @return list<array{id:string,label:string,fn:?callable}> */
    public static function validators(): array
    {
        $row = static fn (string $id, string $label, ?string $fn = null): array => ['id' => $id, 'label' => $label, 'fn' => $fn === null ? null : [self::class, $fn]];
        return [
            $row('auto', 'Detect automatically'),
            $row('es-nif', 'Spain — NIF / CIF / NIE', 'validateEsNif'),
            $row('fr-siren', 'France — SIREN', 'validateFrSiren'),
            $row('fr-siret', 'France — SIRET', 'validateFrSiret'),
            $row('gb-company', 'United Kingdom — company number', 'validateGbCompanyNumber'),
            $row('ie-cro', 'Ireland — CRO number', 'validateIeCro'),
            $row('pl-nip', 'Poland — NIP', 'validatePlNip'),
            $row('pl-regon', 'Poland — REGON', 'validatePlRegon'),
            $row('no-orgnr', 'Norway — organisasjonsnummer', 'validateNoOrgnr'),
            $row('fi-ytunnus', 'Finland — Y-tunnus', 'validateFiYtunnus'),
            $row('se-orgnr', 'Sweden — organisationsnummer', 'validateSeOrgnr'),
            $row('be-enterprise', 'Belgium — enterprise number', 'validateBeEnterprise'),
            $row('hr-mbs', 'Croatia — MBS (court register)', 'validateHrMbs'),
            $row('hr-oib', 'Croatia — OIB', 'validateHrOib'),
            $row('dk-cvr', 'Denmark — CVR', 'validateDkCvr'),
            $row('ee-registry-code', 'Estonia — registry code (registrikood)', 'validateEeRegistryCode'),
            $row('sk-ico', 'Slovakia — IČO', 'validateSkIco'),
            $row('ch-uid', 'Switzerland — UID', 'validateChUid'),
            $row('lv-regcode', 'Latvia — registration number', 'validateLvRegcode'),
            $row('cy-number', 'Cyprus — registration number', 'validateCyNumber'),
            $row('mt-number', 'Malta — Malta Business Registry number', 'validateMtNumber'),
            $row('cz-ico', 'Czech Republic — IČO', 'validateCzIco'),
            $row('ro-cui', 'Romania — CUI', 'validateRoCui'),
            $row('lt-code', 'Lithuania — company code (juridinio asmens kodas)', 'validateLtCode'),
            $row('ca-corporation', 'Canada — federal corporation number', 'validateCaCorporationNumber'),
            $row('au-acn', 'Australia — ACN / ARBN', 'validateAuAcn'),
            $row('il-company', 'Israel — company number (ח.פ.)', 'validateIlCompanyNumber'),
            $row('sg-uen', 'Singapore — UEN', 'validateSgUen'),
            $row('jp-corporate-number', 'Japan — corporate number (法人番号)', 'validateJpCorporateNumber'),
            $row('tw-ubn', 'Taiwan — unified business number (統一編號)', 'validateTwUbn'),
            $row('co-nit', 'Colombia — NIT', 'validateCoNit'),
            $row('br-cnpj', 'Brazil — CNPJ', 'validateBrCnpj'),
            $row('ar-cuit', 'Argentina — CUIT', 'validateArCuit'),
            $row('ua-edrpou', 'Ukraine — EDRPOU', 'validateUaEdrpou'),
            $row('rs-mb', 'Serbia — matični broj', 'validateRsMb'),
            $row('si-ms', 'Slovenia — matična številka', 'validateSiMaticna'),
            $row('ec-ruc', 'Ecuador — RUC', 'validateEcRuc'),
            $row('cl-rut', 'Chile — RUT', 'validateClRut'),
            $row('nl-kvk', 'Netherlands — KVK number', 'validateNlKvk'),
            $row('eu-vat', 'EU VAT number', 'validateEuVat'),
        ];
    }

    /** Rows of the reference table whose validator is not in validators(). */
    private const OWN = ['us-number' => 'validateUsNumber', 'au-abn' => 'validateAuAbn', 'de-lei' => 'validateLei', 'mx-lei' => 'validateLei'];

    /**
     * Validate a number with the validator of this id: the "id" of a row of the reference table ('es-nif', 'fr-siren',
     * 'au-abn'), or 'auto' to guess the type.
     *
     * @throws InvalidArgumentException on an unknown id
     * @return array<string,mixed>
     */
    public static function validate(string $id, mixed $input): array
    {
        if ($id === 'auto') {
            return self::autoDetect($input);
        }
        $fn = isset(self::OWN[$id]) ? [self::class, self::OWN[$id]] : null;
        if ($fn === null) {
            foreach (self::validators() as $v) {
                if ($v['id'] === $id && $v['fn'] !== null) {
                    $fn = $v['fn'];
                    break;
                }
            }
        }
        if ($fn === null) {
            $ids = array_merge(array_keys(self::OWN), array_map(static fn (array $v): string => $v['id'], array_filter(self::validators(), static fn (array $v): bool => $v['fn'] !== null)));
            throw new InvalidArgumentException("Unknown validator \"{$id}\". Use 'auto' or one of: " . implode(', ', $ids));
        }
        return $fn($input);
    }

    /**
     * Best-effort guess when the type is unknown; the result carries 'detectedAs'.
     *
     * @return array<string,mixed>
     */
    public static function autoDetect(mixed $input): array
    {
        $v = self::clean($input);
        $d = self::digits($input);
        $raw = self::jtrim(self::str($input));
        $n = strlen($d);
        $tries = [];
        if (self::is('/^[0-9]{6,7}-[0-9]$/D', $raw)) {
            $tries[] = ['fi-ytunnus', 'validateFiYtunnus'];
        }
        if (self::is('/^[0-9]{6}-[0-9]{4}$/D', $raw)) {
            $tries[] = ['se-orgnr', 'validateSeOrgnr'];
        }
        if (self::is('/^[01][0-9]{3}[. ][0-9]{3}[. ][0-9]{3}$/D', $raw)) {
            $tries[] = ['be-enterprise', 'validateBeEnterprise'];
        }
        if (self::is('/^CHE/', $v)) {
            $tries[] = ['ch-uid', 'validateChUid'];
        }
        if (self::is('/^[A-Z]{2}/', $v) && isset(self::VAT_PATTERNS[substr($v, 0, 2)])) {
            $tries[] = ['eu-vat', 'validateEuVat'];
        }
        if (self::is('/^[A-Z0-9]{9}$/D', $v) && self::is('/[A-Z]/', $v)) {
            $tries[] = ['es-nif', 'validateEsNif'];
        }
        if ($n === 14) {
            array_push($tries, ['fr-siret', 'validateFrSiret'], ['pl-regon', 'validatePlRegon']);
        }
        if ($n === 9) {
            array_push($tries, ['no-orgnr', 'validateNoOrgnr'], ['fr-siren', 'validateFrSiren'], ['pl-regon', 'validatePlRegon'], ['hr-mbs', 'validateHrMbs']);
        }
        if ($n === 10) {
            array_push($tries, ['pl-nip', 'validatePlNip'], ['se-orgnr', 'validateSeOrgnr'], ['be-enterprise', 'validateBeEnterprise']);
        }
        if ($n === 11) {
            array_push($tries, ['hr-oib', 'validateHrOib'], ['lv-regcode', 'validateLvRegcode']);
        }
        if (self::is('/^(?:HE|AE)[0-9]{1,9}$/D', $v)) {
            $tries[] = ['cy-number', 'validateCyNumber'];
        }
        if ($n === 12 && str_starts_with($d, '16')) {
            $tries[] = ['se-orgnr', 'validateSeOrgnr'];
        }
        if (self::is('/^([0-9]{8}|[A-Z]{2}[0-9]{6})$/D', $v)) {
            $tries[] = ['gb-company', 'validateGbCompanyNumber'];
        }
        if ($n >= 4 && $n <= 7) {
            $tries[] = ['ie-cro', 'validateIeCro'];
        }
        foreach ($tries as [$id, $fn]) {
            $r = self::$fn($input);
            if ($r['ok'] && ($r['checkDigit'] ?? null) !== 'advisory_bad') {
                return $r + ['detectedAs' => $id];
            }
        }
        return ['ok' => false, 'reason' => 'No European identifier format matched. Pick a type above to see why.', 'detectedAs' => null];
    }
}
