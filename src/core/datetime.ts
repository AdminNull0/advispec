/**
 * Strict RFC 3339 date-time validator and UTC arithmetic.
 *
 * Why not Date.parse()? V8 accepts non-standard strings like "2024-02-31",
 * silently rolling them over to "2024-03-02", and accepts local dates without
 * timezone designators. In security advisories and EoL cutoffs, silent date
 * rollover causes wrong compliance decisions.
 */

export interface ParsedDateTime {
  readonly raw: string;
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly hour: number;
  readonly minute: number;
  readonly second: number;
  readonly millisecond: number;
  /** Offset from UTC in minutes (positive = east of UTC, negative = west). */
  readonly offsetMinutes: number;
  /** Canonical UTC epoch milliseconds. */
  readonly epochMs: number;
  /** Whether the input used a leap second (second === 60). */
  readonly isLeapSecond: boolean;
}

const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?([Zz]|[+-](\d{2}):(\d{2}))$/;

/** Gregorian leap year rule: divisible by 4, except centuries not divisible by 400. */
export function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

export function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2:
      return isLeapYear(year) ? 29 : 28;
    default:
      return 0;
  }
}

export type DateTimeParseResult =
  | { readonly ok: true; readonly value: ParsedDateTime }
  | { readonly ok: false; readonly code: string; readonly message: string };

export function parseRfc3339(input: string): DateTimeParseResult {
  if (typeof input !== 'string' || input.length === 0) {
    return {
      ok: false,
      code: 'DATETIME_EMPTY',
      message: 'Timestamp must be a non-empty RFC 3339 string.',
    };
  }

  const m = RFC3339_RE.exec(input);
  if (!m) {
    return {
      ok: false,
      code: 'DATETIME_INVALID_FORMAT',
      message: `Invalid RFC 3339 timestamp format: "${input}". Expected YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM).`,
    };
  }

  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracStr = m[7] ?? '';
  const tz = m[8]!;

  if (month < 1 || month > 12) {
    return {
      ok: false,
      code: 'DATETIME_INVALID_MONTH',
      message: `Month ${month} out of range (01–12) in "${input}".`,
    };
  }

  const maxDay = daysInMonth(year, month);
  if (day < 1 || day > maxDay) {
    return {
      ok: false,
      code: 'DATETIME_INVALID_DAY',
      message: `Day ${day} out of range (01–${String(maxDay).padStart(2, '0')}) for ${year}-${String(month).padStart(2, '0')}.`,
    };
  }

  if (hour > 23) {
    return {
      ok: false,
      code: 'DATETIME_INVALID_HOUR',
      message: `Hour ${hour} out of range (00–23) in "${input}".`,
    };
  }

  if (minute > 59) {
    return {
      ok: false,
      code: 'DATETIME_INVALID_MINUTE',
      message: `Minute ${minute} out of range (00–59) in "${input}".`,
    };
  }

  let offsetMinutes = 0;
  if (tz !== 'Z' && tz !== 'z') {
    const sign = tz[0] === '-' ? -1 : 1;
    const offH = Number(m[9]);
    const offM = Number(m[10]);
    if (offH > 23 || offM > 59) {
      return {
        ok: false,
        code: 'DATETIME_INVALID_OFFSET',
        message: `Timezone offset "${tz}" out of range (±23:59).`,
      };
    }
    offsetMinutes = sign * (offH * 60 + offM);
  }

  // RFC 3339 permits second 60 only for UTC leap second 23:59:60 (June 30 or Dec 31).
  let isLeapSecond = false;
  if (second > 60) {
    return {
      ok: false,
      code: 'DATETIME_INVALID_SECOND',
      message: `Second ${second} out of range (00–59, or 60 on UTC leap-second boundary) in "${input}".`,
    };
  }
  if (second === 60) {
    const localAsUtc = Date.UTC(year, month - 1, day, hour, minute, 0) - offsetMinutes * 60_000;
    const utcCheck = new Date(localAsUtc);
    const isValidUtcBoundary =
      utcCheck.getUTCHours() === 23 &&
      utcCheck.getUTCMinutes() === 59 &&
      ((utcCheck.getUTCMonth() === 5 && utcCheck.getUTCDate() === 30) ||
        (utcCheck.getUTCMonth() === 11 && utcCheck.getUTCDate() === 31));
    if (!isValidUtcBoundary) {
      return {
        ok: false,
        code: 'DATETIME_INVALID_LEAP_SECOND',
        message: `Leap second (:60) is only permitted at 23:59:60Z on June 30 or December 31: "${input}".`,
      };
    }
    isLeapSecond = true;
  }

  // Truncate fractional seconds beyond milliseconds deterministically.
  const msStr = fracStr.padEnd(3, '0').slice(0, 3);
  const millisecond = Number(msStr);

  // Use explicit year correction so years 0000–0099 are not shifted to 1900–1999 by Date.UTC.
  const baseDate = new Date(0);
  baseDate.setUTCFullYear(year, month - 1, day);
  const effectiveSecond = isLeapSecond ? 59 : second;
  baseDate.setUTCHours(hour, minute, effectiveSecond, millisecond);
  const epochMs = baseDate.getTime() - offsetMinutes * 60_000;

  return {
    ok: true,
    value: {
      raw: input,
      year,
      month,
      day,
      hour,
      minute,
      second,
      millisecond,
      offsetMinutes,
      epochMs,
      isLeapSecond,
    },
  };
}

/** Whole calendar days from `fromEpochMs` to `toEpochMs`, floored toward -Infinity. */
export function wholeDaysBetween(fromEpochMs: number, toEpochMs: number): number {
  return Math.floor((toEpochMs - fromEpochMs) / 86_400_000);
}
