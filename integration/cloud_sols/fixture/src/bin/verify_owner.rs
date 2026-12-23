//! Offline verifier only. Its caller obtains an independent Mainnet singleton tip.
//! Input via stdin, no private key, wallet RPC, signature output, or transaction.
use anyhow::{Context, Result, ensure};
use chia_protocol::Bytes32;
use chia_sdk_driver::{
    Layer, P2Singleton, Puzzle, SingletonLayer, SpendContext, VaultMessageProof,
    verify_vault_signed_message,
};
use chia_sdk_types::MAINNET_CONSTANTS;
use clvm_utils::ToTreeHash;
use std::io::{self, Read};

fn parse(s: &str) -> Result<Bytes32> {
    let value = Bytes32::new(
        hex::decode(s)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("binding"))?,
    );
    ensure!(value != Bytes32::default(), "empty");
    Ok(value)
}

fn check() -> Result<()> {
    let mut input = String::new();
    io::stdin().take(152001).read_to_string(&mut input)?;
    let lines: Vec<_> = input.lines().collect();
    ensure!(input.len() <= 152000 && lines.len() == 5, "format");
    let launcher = parse(lines[0])?;
    let tip_puzzle = parse(lines[1])?;
    let primary = parse(lines[2])?;
    let message = lines[3].as_bytes();
    ensure!(
        message.starts_with(b"Solslot Mainnet | solslot.com | Check vault control only. ")
            && message.len() <= 1024,
        "domain"
    );
    ensure!(
        lines[4].len() <= 150000 && lines[4].starts_with("vaultsig1"),
        "proof"
    );
    let expected: Bytes32 = P2Singleton::new(launcher, 0).tree_hash().into();
    ensure!(primary == expected, "address");
    let proof = VaultMessageProof::decode_string(lines[4])?;
    ensure!(
        proof.controller_spends.is_empty()
            && proof.coin_spend.coin.puzzle_hash == tip_puzzle
            && proof.coin_spend.coin.amount == 1,
        "unexpected coin"
    );
    let ctx = &mut SpendContext::new();
    let ptr = ctx.alloc(&proof.coin_spend.puzzle_reveal)?;
    let layer = SingletonLayer::<Puzzle>::parse_puzzle(ctx, Puzzle::parse(ctx, ptr))?
        .context("singleton")?;
    ensure!(layer.launcher_id == launcher, "launcher");
    // The SDK independently reconstructs the full puzzle hash from the launcher
    // and inner puzzle, and requires it to match the externally pinned coin.
    let inner = layer.inner_puzzle.curried_puzzle_hash().into();
    let signed = verify_vault_signed_message(
        &proof,
        launcher,
        inner,
        MAINNET_CONSTANTS.genesis_challenge,
        None,
    )?;
    ensure!(
        signed.len() == 1 && signed[0].as_ref() == message,
        "message"
    );
    Ok(())
}
fn main() {
    if check().is_err() {
        std::process::exit(1)
    }
    println!("verified");
}
