//! Convert physical values only after applying the independent validity mask.
use super::{Cell, ColumnLayout};

pub(super) fn physical(col: &ColumnLayout) -> Result<u8, &'static str> {
    Ok(match col.ty {
        10 => 28,
        15 => 13,
        19 => 14,
        21 => match col.decimal.ok_or("unknown_decimal_width")?.0 {
            1..=4 => 12,
            5..=9 => 13,
            10..=18 => 14,
            _ => return Err("unsupported_decimal_width"),
        },
        22 => 30,
        23 => 31,
        other => other,
    })
}

fn date(days: i128) -> Result<String, &'static str> {
    // Gregorian years starting in March make the leap day the final day
    // of a year. Translate the Unix epoch to that origin in 400-year eras.
    if !(-719162..=2932896).contains(&days) {
        return Err("date_out_of_range");
    }
    let z = days + 719468;
    let era = z / 146097;
    let d = z % 146097;
    let y = (d - d / 1460 + d / 36524 - d / 146096) / 365;
    let ordinal = d - (365 * y + y / 4 - y / 100);
    let m = (5 * ordinal + 2) / 153;
    let day = ordinal - (153 * m + 2) / 5 + 1;
    let month = if m < 10 { m + 3 } else { m - 9 };
    let year = 400 * era + y + i128::from(month <= 2);
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

pub(super) fn logical(col: &ColumnLayout, n: i128) -> Result<Cell, &'static str> {
    Ok(match col.ty {
        10 if n == 0 || n == 1 => Cell::Bool(n == 1),
        10 => return Err("invalid_boolean"),
        15 => Cell::Text(date(n)?),
        19 => {
            let day = date(n.div_euclid(86_400_000_000))?;
            let us = n.rem_euclid(86_400_000_000);
            let seconds = us / 1_000_000;
            Cell::Text(format!(
                "{day} {:02}:{:02}:{:02}.{:06}",
                seconds / 3600,
                seconds / 60 % 60,
                seconds % 60,
                us % 1_000_000
            ))
        }
        21 => {
            let (width, scale) = col.decimal.ok_or("unknown_decimal_width")?;
            if n.abs() >= 10i128.pow(width.into()) {
                return Err("invalid_decimal");
            }
            let mut digits = format!("{:0width$}", n.abs(), width = scale as usize + 1);
            if scale > 0 {
                digits.insert(digits.len() - scale as usize, '.');
            }
            if n < 0 {
                digits.insert(0, '-');
            }
            Cell::Text(digits)
        }
        22 => {
            let v = f32::from_bits(n as u32);
            if !v.is_finite() {
                return Err("non_finite_float");
            }
            Cell::Float(v)
        }
        23 => {
            let v = f64::from_bits(n as u64);
            if !v.is_finite() {
                return Err("non_finite_float");
            }
            Cell::Double(v)
        }
        _ => Cell::Number(n),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gregorian_boundaries() {
        for (days, expected) in [
            (-719162, "0001-01-01"),
            (-1, "1969-12-31"),
            (0, "1970-01-01"),
            (11016, "2000-02-29"),
            (2932896, "9999-12-31"),
        ] {
            assert_eq!(date(days).unwrap(), expected);
        }
        assert!(date(i32::MAX.into()).is_err());
    }
}
