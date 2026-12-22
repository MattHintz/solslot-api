// Synthetic WebAuthn fixture. No live secrets, no network and no provider API.
use anyhow::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chia_protocol::Bytes32;
use chia_puzzle_types::Memos;
use chia_sdk_driver::{
    InnerPuzzleSpend, Launcher, MipsSpend, P2Singleton, Spend, SpendContext, VaultMessageProof,
    calculate_vault_puzzle_message, mips_puzzle_hash, vault_message_envelope,
};
use chia_sdk_test::R1Pair;
use chia_sdk_types::{
    Conditions, Mod,
    conditions::SendMessage,
    puzzles::{PasskeyMemberPuzzleAssert, PasskeyMemberPuzzleAssertSolution},
};
use chia_sha2::Sha256;
use chia_traits::Streamable;
use clvm_utils::ToTreeHash;

fn h(s: &str) -> Bytes32 {
    Bytes32::new(hex::decode(s).unwrap().try_into().unwrap())
}
fn sha(b: &[u8]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(b);
    d.finalize()
}
fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().collect();
    let ctx = &mut SpendContext::new();
    let seed = u64::from_str_radix(&a[1][..16], 16)?;
    let rotated = std::env::var("DIRECT_FIXTURE_ROTATED").ok().as_deref() == Some("1");
    let rotate = a.len() == 3 && a[2] == "simulated-rotation";
    let pair = R1Pair::new(if rotated { !seed } else { seed });
    let member = PasskeyMemberPuzzleAssert::new(pair.pk);
    let custody = mips_puzzle_hash(0, vec![], member.curry_tree_hash(), true);
    let (_, mut vault) = Launcher::new(h(&a[1]), 1).mint_vault(ctx, custody, ())?;
    ctx.take();
    // Reconstruct normal successors in this isolated test fixture only.
    let depth: u8 = std::env::var("DIRECT_FIXTURE_DEPTH")
        .unwrap_or_else(|_| "0".into())
        .parse()?;
    anyhow::ensure!(depth <= 8);
    for _ in 0..depth {
        vault = vault.child(custody, 1);
    }
    if a.len() == 2 {
        println!(
            "{} {} {}",
            hex::encode(vault.info.launcher_id),
            hex::encode(custody),
            hex::encode(P2Singleton::new(vault.info.launcher_id, 0).tree_hash())
        );
        return Ok(());
    }
    let mut target = None;
    // First customer payment uses the original Chia vault. No Solslot singleton is launched.
    let vault = if a.len() == 6 {
        let next = vault.clone();
        let puzzle = ctx.alloc(&chia_protocol::Program::from(hex::decode(&a[2])?))?;
        let solution = ctx.alloc(&())?;
        let coin = chia_protocol::Coin::new(
            h(&a[3]),
            P2Singleton::new(vault.info.launcher_id, 0)
                .tree_hash()
                .into(),
            a[4].parse()?,
        );
        let spend = P2Singleton::new(vault.info.launcher_id, 0).spend(
            ctx,
            custody.into(),
            1,
            Spend::new(puzzle, solution),
        )?;
        ctx.spend(coin, spend)?;
        target = Some((h(&a[5]), ctx.tree_hash(puzzle).to_vec()));
        next
    } else {
        vault
    };
    let delegated = if rotate {
        let member = PasskeyMemberPuzzleAssert::new(R1Pair::new(!seed).pk);
        let new_custody = mips_puzzle_hash(0, vec![], member.curry_tree_hash(), true);
        ctx.delegated_spend(Conditions::new().create_coin(new_custody.into(), 1, Memos::None))?
    } else if a.len() == 3 {
        vault_message_envelope(ctx, &vault, &[a[2].as_bytes().to_vec().into()])?
    } else {
        let (to, msg) = match target {
            Some(pair) => pair,
            None => (h(&a[3]), hex::decode(&a[2])?),
        };
        let id = ctx.alloc(&to)?;
        let conditions = Conditions::new()
            .create_coin(custody.into(), 1, Memos::None)
            .with(SendMessage::new(23, msg.into(), vec![id]));
        ctx.delegated_spend(conditions)?
    };
    let digest = calculate_vault_puzzle_message(
        ctx.tree_hash(delegated.puzzle).into(),
        vault.coin.puzzle_hash,
    );
    let challenge = URL_SAFE_NO_PAD.encode(sha(&digest));
    let json = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://test.invalid","crossOrigin":false}}"#
    );
    let auth = vec![0x49; 37];
    let mut bytes = auth.clone();
    bytes.extend(sha(json.as_bytes()));
    let signature = pair.sk.sign_prehashed(&sha(&bytes))?;
    let solution = ctx.alloc(&PasskeyMemberPuzzleAssertSolution {
        authenticator_data: auth.into(),
        challenge_index: json.find("\"challenge\":").unwrap(),
        client_data_json: json.into_bytes().into(),
        signature,
        puzzle_hash: vault.coin.puzzle_hash,
    })?;
    let mut mips = MipsSpend::new(delegated);
    mips.members.insert(
        custody,
        InnerPuzzleSpend::new(0, vec![], Spend::new(ctx.curry(member)?, solution)),
    );
    vault.spend(ctx, &mips)?;
    let mut all = ctx.take();
    let coin_spend = all.pop().unwrap();
    if a.len() == 3 && !rotate {
        let proof = VaultMessageProof::new(coin_spend, Default::default());
        println!("{}", proof.encode_string()?);
    } else {
        println!("{}", hex::encode(coin_spend.to_bytes()?));
        for cs in all {
            println!("{}", hex::encode(cs.to_bytes()?));
        }
    }
    Ok(())
}
