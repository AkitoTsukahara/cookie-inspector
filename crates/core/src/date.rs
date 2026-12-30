// RFC6265bis-22 §5.1.1 uses tokens rather than a strict HTTP date format.
fn digits(s: &str, min: usize, max: usize) -> Option<i64> {
    let len = s.bytes().take_while(u8::is_ascii_digit).count();
    if !(min..=max).contains(&len) {
        return None;
    }
    s[..len].parse().ok()
}

fn clock(s: &str) -> Option<(i64, i64, i64)> {
    let (hour, tail) = s.split_once(':')?;
    let (minute, second) = tail.split_once(':')?;
    Some((
        digits(hour, hour.len(), 2).filter(|_| !hour.is_empty())?,
        digits(minute, minute.len(), 2).filter(|_| !minute.is_empty())?,
        digits(second, 1, 2)?,
    ))
}

pub(crate) fn expires(s: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in s
        .split(|c| matches!(c,'\t'|' '..='/'|';'..='@'|'['..='`'|'{'..='~'))
        .filter(|s| !s.is_empty())
    {
        if time.is_none() {
            time = clock(token);
            if time.is_some() {
                continue;
            }
        }
        if day.is_none() {
            day = digits(token, 1, 2);
            if day.is_some() {
                continue;
            }
        }
        if month.is_none() {
            month = token
                .get(..3)
                .and_then(|m| MONTHS.iter().position(|v| v.eq_ignore_ascii_case(m)))
                .filter(|_| !token.as_bytes().get(3).is_some_and(u8::is_ascii_digit));
            if month.is_some() {
                continue;
            }
        }
        if year.is_none() {
            year = digits(token, 2, 4);
        }
    }
    let (h, m, s) = time?;
    let (day, month) = (day?, month?);
    let y = match year? {
        n @ 0..=69 => 2000 + n,
        n @ 70..=99 => 1900 + n,
        n => n,
    };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if y < 1601 || !(1..=lengths[month]).contains(&day) || h > 23 || m > 59 || s > 59 {
        return None;
    }
    let before = |y: i64| {
        let n = y - 1;
        n * 365 + n / 4 - n / 100 + n / 400
    };
    let days = before(y) - before(1970) + lengths[..month].iter().sum::<i64>() + day - 1;
    Some(days * 86400 + h * 3600 + m * 60 + s)
}
