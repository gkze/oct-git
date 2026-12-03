// SPDX-FileCopyrightText: Heiko Schaefer <heiko@schaefer.name>
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::PathBuf;

use card_backend_pcsc::PcscBackend;
use openpgp_card::{Card, state::Open};

fn parse_card_order(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .flat_map(|line| line.split(|c: char| c == ',' || c.is_whitespace()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .collect()
}

fn card_order_config_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("openpgp-card").join("card-order"));
    }
    let home = std::env::var("HOME").ok()?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("openpgp-card")
            .join("card-order"),
    )
}

/// Return preferred OpenPGP card idents (e.g. `0006:33855990`), highest priority first.
///
/// Reads `OPENPGP_CARD_ORDER` if set (comma/whitespace-separated), otherwise
/// `$XDG_CONFIG_HOME/openpgp-card/card-order` (`~/.config/openpgp-card/card-order`).
pub fn preferred_card_order() -> Vec<String> {
    if let Ok(env_val) = std::env::var("OPENPGP_CARD_ORDER") {
        let parsed = parse_card_order(&env_val);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    if let Some(path) = card_order_config_path()
        && let Ok(contents) = std::fs::read_to_string(&path)
    {
        return parse_card_order(&contents);
    }

    Vec::new()
}

fn card_rank(ident: &str, order: &[String]) -> usize {
    let upper = ident.to_ascii_uppercase();
    order
        .iter()
        .position(|o| o == &upper)
        .unwrap_or(usize::MAX)
}

/// Open all plugged-in OpenPGP cards, ordered by `preferred_card_order()`.
/// Cards not listed preserve their original PC/SC enumeration order after listed ones.
pub fn ordered_cards() -> Result<Vec<(String, Card<Open>)>, Box<dyn std::error::Error>> {
    let backends = PcscBackend::cards(None)?;
    let order = preferred_card_order();

    let mut cards = Vec::new();
    for backend in backends.filter_map(|c| c.ok()) {
        let Ok(mut card) = Card::<Open>::new(backend) else {
            continue;
        };
        let Ok(ident) = card
            .transaction()
            .and_then(|tx| tx.application_identifier())
            .map(|aid| aid.ident())
        else {
            continue;
        };
        cards.push((ident, card));
    }

    if !order.is_empty() {
        cards.sort_by_key(|(ident, _)| card_rank(ident, &order));
    }

    Ok(cards)
}

/// Iterate over all connected cards. Query for User PINs for any card that doesn't have a User PIN
/// persisted in openpgp-card-state. Store any User PINs that the OpenPGP card accepts as valid.
pub fn set_pin() -> Result<(), Box<dyn std::error::Error>> {
    for (ident, mut card) in ordered_cards()? {
        let mut tx = card.transaction()?;

        println!("Found OpenPGP card {}", ident);

        if let Ok(Some(pin)) = openpgp_card_state::get_pin(&ident) {
            if tx.verify_user_signing_pin(pin.into()).is_err() {
                // Drop the PIN from the state backend to avoid exhausting the retry counter
                // (and locking up the User PIN).
                openpgp_card_state::drop_pin(&ident)?;

                println!("  An invalid User PIN has been dropped from openpgp-card-state");

                if let Err(e) = get_and_store_pin(&mut tx, &ident) {
                    eprintln!("  Failed to set a new User PIN for the card: {}", e);
                }
            } else {
                println!("  A valid User PIN is available via openpgp-card-state");
            }
        } else {
            println!("  No User PIN is stored in openpgp-card-state");

            if let Err(e) = get_and_store_pin(&mut tx, &ident) {
                eprintln!("  Failed to store a new User PIN: {}", e);
            }
        }

        println!();
    }

    Ok(())
}

fn get_and_store_pin(
    tx: &mut openpgp_card::Card<openpgp_card::state::Transaction<'_>>,
    ident: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let pin = rpassword::prompt_password("  Enter User PIN to store (or <Enter> to skip): ")?;

    // Only continue processing this card if the user entered a non-empty value
    if !pin.is_empty() {
        // Present the PIN to the card
        tx.verify_user_signing_pin(pin.clone().into())?;

        // The card liked this User PIN, persist it via openpgp_card_state
        openpgp_card_state::set_pin(ident, &pin, None)?;

        println!("  User PIN has been stored in openpgp-card-state");
    } else {
        println!("  Skipped");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_order_handles_comments_commas_and_case() {
        let raw = "
            # Dock NFCs first
            0006:33855990, 0006:38837282 # inline comment
            0006:38751311
        ";
        assert_eq!(
            parse_card_order(raw),
            vec!["0006:33855990", "0006:38837282", "0006:38751311"]
        );
    }

    #[test]
    fn sort_preserves_unlisted_cards_after_listed() {
        let order = parse_card_order("0006:33855990,0006:38837282,0006:38751311");
        let mut cards = vec![
            "0006:99999999",
            "0006:38751311",
            "0006:33855990",
            "0006:11111111",
        ];
        cards.sort_by_key(|ident| card_rank(ident, &order));
        assert_eq!(
            cards,
            vec![
                "0006:33855990",
                "0006:38751311",
                "0006:99999999",
                "0006:11111111"
            ]
        );
    }
}
