use crate::{
    amount::{format_amount, parse_amount},
    approval::{Approval, Parsed},
    cli::{ApproveArgs, Context, TransferArgs},
    cluster::Cluster,
    config, ix,
    key::{self, VaultKey},
    rpc::parse_address,
    token::{self, Mint},
    tx::{self, CU_DEPOSIT, CU_VAULT},
    vault,
};
use anyhow::{bail, Context as _, Result};
use shorlock_interface::{Hash, HostSha256, Withdrawal};
use solana_address::Address;
use solana_hash::Hash as SolanaHash;
use solana_signer::Signer;
use std::path::Path;

fn base58(hash: &Hash) -> String {
    SolanaHash::new_from_array(*hash).to_string()
}

fn addr(bytes: &[u8; 32]) -> Address {
    Address::new_from_array(*bytes)
}

pub fn keygen(ctx: &Context) -> Result<()> {
    let path = ctx.paths.key();
    if path.exists() {
        bail!(
            "{} already exists and may control a funded vault; move it somewhere safe first if you want a new key",
            path.display()
        );
    }
    let key = VaultKey::generate()?;
    key.save(&path)?;
    eprintln!(
        "saved a new Falcon-512 vault key (key hash {}) to {}",
        base58(&key.fingerprint()),
        path.display()
    );
    eprintln!(
        "back it up: it is the only way to withdraw from your vault, and nobody can recover it"
    );
    println!("{}", path.display());
    Ok(())
}

pub fn program_id(ctx: &Context) -> Result<()> {
    println!("{}", ctx.cluster()?.program);
    Ok(())
}

pub fn address(ctx: &Context) -> Result<()> {
    let key = ctx.vault_key()?;
    println!("{}", vault::address(&ctx.cluster()?, &key));
    Ok(())
}

fn already_exists(vault_address: &Address) {
    eprintln!("vault {vault_address} already exists");
    println!("{vault_address}");
}

pub fn create(ctx: &Context) -> Result<()> {
    let key = ctx.vault_key()?;
    let cluster = ctx.cluster()?;
    let vault_address = vault::address(&cluster, &key);
    if vault::fetch(&ctx.rpc, &cluster.program, &vault_address)?.is_some() {
        already_exists(&vault_address);
        return Ok(());
    }
    let payer = ctx.fee_payer()?;
    let instruction = ix::initialize_vault(
        &cluster.program,
        &payer.pubkey(),
        &vault_address,
        &cluster.genesis,
        key.public_key(),
    );
    let sent = tx::submit(
        &ctx.rpc,
        &payer,
        &[instruction],
        &ctx.tx_config(&cluster, CU_VAULT, true),
    );
    // Someone may have created it first. Its address commits to this key and domain, so
    // whoever did, it is this key's vault.
    if sent.is_err()
        && matches!(
            vault::fetch(&ctx.rpc, &cluster.program, &vault_address),
            Ok(Some(_))
        )
    {
        already_exists(&vault_address);
        return Ok(());
    }
    let signature = sent?;
    eprintln!("created vault {vault_address} in transaction {signature}");
    println!("{vault_address}");
    Ok(())
}

pub fn deposit(ctx: &Context, mint: &str, amount: &str) -> Result<()> {
    let key = ctx.vault_key()?;
    let cluster = ctx.cluster()?;
    let vault_address = vault::address(&cluster, &key);
    vault::require(&ctx.rpc, &cluster.program, &vault_address)?;
    let mint = token::fetch_mint(&ctx.rpc, &parse_address(mint).context("mint")?)?;
    mint.ensure_supported()?;
    let raw = parse_amount(amount, mint.decimals)?;
    if raw == 0 {
        bail!("amount must be greater than zero");
    }
    if let Some(authority) = mint.freeze_authority {
        eprintln!(
            "warning: mint {} has a freeze authority ({authority}): the issuer can freeze any account, including this vault's",
            mint.address
        );
    }
    let payer = ctx.fee_payer()?;
    let owner = payer.pubkey();
    let source = ix::associated_token_address(&owner, &mint.address, &mint.token_program);
    let held = ctx
        .rpc
        .account(&source)?
        .and_then(|account| token::parse_token_account(&account.data))
        .map_or(0, |account| account.amount);
    if held < raw {
        bail!(
            "{owner} holds {} in {source}, less than {}",
            format_amount(held, mint.decimals),
            format_amount(raw, mint.decimals)
        );
    }
    let destination =
        ix::associated_token_address(&vault_address, &mint.address, &mint.token_program);
    let instructions = [
        ix::create_associated_token_account_idempotent(
            &owner,
            &vault_address,
            &mint.address,
            &mint.token_program,
        ),
        ix::transfer_checked(
            &mint.token_program,
            &source,
            &mint.address,
            &destination,
            &owner,
            raw,
            mint.decimals,
        ),
    ];
    let signature = tx::submit(
        &ctx.rpc,
        &payer,
        &instructions,
        &ctx.tx_config(&cluster, CU_DEPOSIT, true),
    )?;
    eprintln!(
        "deposited {} into {destination} in transaction {signature}",
        format_amount(raw, mint.decimals)
    );
    println!("{signature}");
    Ok(())
}

pub fn balance(ctx: &Context) -> Result<()> {
    let key = ctx.vault_key()?;
    let vault_address = vault::address(&ctx.cluster()?, &key);
    let accounts = token::token_accounts(&ctx.rpc, &vault_address)?;
    if accounts.is_empty() {
        eprintln!("vault {vault_address} holds no tokens");
    }
    for (account_address, account) in accounts {
        let (amount, note) = match token::fetch_mint(&ctx.rpc, &account.mint) {
            Ok(mint) => (
                format_amount(account.amount, mint.decimals),
                match mint.unsupported_extensions() {
                    Some(unsupported) if unsupported.is_empty() => String::new(),
                    Some(unsupported) => format!(
                        "  (Token-2022 extensions {unsupported:?} can move or block these tokens without the vault key)"
                    ),
                    None => "  (unreadable Token-2022 extensions)".to_owned(),
                },
            ),
            Err(_) => (format!("{} base units", account.amount), String::new()),
        };
        println!("{}  {amount}  {account_address}{note}", account.mint);
    }
    Ok(())
}

/// Warns, without refusing, when the source cannot cover the withdrawal yet: an approval
/// may be signed before the deposit that funds it.
fn check_source(
    ctx: &Context,
    source: &Address,
    vault_address: &Address,
    mint: &Mint,
    amount: u64,
) -> Result<()> {
    let Some(account) = ctx.rpc.account(source)? else {
        eprintln!(
            "warning: {source} does not exist yet; this withdrawal fails unless tokens arrive there before it expires"
        );
        return Ok(());
    };
    let held = token::parse_token_account(&account.data)
        .filter(|held| {
            account.owner == mint.token_program
                && held.owner == *vault_address
                && held.mint == mint.address
        })
        .with_context(|| {
            format!(
                "{source} is not a token account of mint {} owned by vault {vault_address}",
                mint.address
            )
        })?;
    if held.amount < amount {
        eprintln!(
            "warning: the vault holds {} in {source}, less than {}; this withdrawal fails unless more arrives before it expires",
            format_amount(held.amount, mint.decimals),
            format_amount(amount, mint.decimals)
        );
    }
    Ok(())
}

/// Signs one withdrawal out of `vault_address`. Works for any mint a vault holds: extensions
/// are a deposit-time question, so tokens already inside can always leave.
fn sign_withdrawal(
    ctx: &Context,
    cluster: &Cluster,
    key: &VaultKey,
    vault_address: &Address,
    args: &TransferArgs,
) -> Result<Approval> {
    let vault = vault::require(&ctx.rpc, &cluster.program, vault_address)?;
    if vault.header.key_hash != key.fingerprint() {
        eprintln!(
            "warning: vault {vault_address} belongs to a different key; the program will reject this approval"
        );
    }
    let mint = token::fetch_mint(&ctx.rpc, &parse_address(&args.mint).context("mint")?)?;
    let amount = parse_amount(&args.amount, mint.decimals)?;
    if amount == 0 {
        bail!("amount must be greater than zero");
    }
    let recipient = parse_address(&args.recipient).context("recipient")?;
    if let Some(account) = ctx.rpc.account(&recipient)? {
        if token::is_token_program(&account.owner) {
            bail!("{recipient} is a token account or mint, not a wallet; pass the wallet that should own the tokens");
        }
    }
    let source = match &args.source {
        Some(text) => parse_address(text).context("source")?,
        None => ix::associated_token_address(vault_address, &mint.address, &mint.token_program),
    };
    check_source(ctx, &source, vault_address, &mint, amount)?;
    let slot = ctx.rpc.slot()?;
    let expiry_slot = slot
        .checked_add(args.expires_in)
        .context("--expires-in is too large")?;
    let withdrawal = Withdrawal {
        program_id: cluster.program.to_bytes(),
        vault: vault_address.to_bytes(),
        token_program: mint.token_program.to_bytes(),
        mint: mint.address.to_bytes(),
        source: source.to_bytes(),
        destination: ix::associated_token_address(&recipient, &mint.address, &mint.token_program)
            .to_bytes(),
        recipient: recipient.to_bytes(),
        amount,
        decimals: mint.decimals,
        counter: vault.header.counter,
        expiry_slot,
    };
    let signature = key.sign(&withdrawal.digest::<HostSha256>())?;
    eprintln!(
        "approved {} of {} from vault {vault_address} to {recipient} (counter {}), valid through slot {expiry_slot}; the cluster is at slot {slot}",
        format_amount(amount, mint.decimals),
        mint.address,
        vault.header.counter
    );
    Ok(Approval::new(&cluster.genesis, &withdrawal, &signature))
}

pub fn approve(ctx: &Context, args: &ApproveArgs) -> Result<()> {
    let key = ctx.vault_key()?;
    let cluster = ctx.cluster()?;
    let vault_address = match &args.vault {
        Some(text) => parse_address(text).context("--vault")?,
        None => vault::address(&cluster, &key),
    };
    let approval = sign_withdrawal(ctx, &cluster, &key, &vault_address, &args.transfer)?;
    let json = approval.to_json()?;
    match &args.out {
        Some(path) => {
            config::write_new(path, json.as_bytes(), 0o644)?;
            eprintln!("wrote {}", path.display());
        }
        None => print!("{json}"),
    }
    Ok(())
}

/// Refuses an approval signed for another cluster or for another Shorlock program.
fn check_target(cluster: &Cluster, parsed: &Parsed) -> Result<()> {
    if parsed.genesis_hash != cluster.genesis {
        bail!(
            "this approval is for the cluster with genesis hash {}, but this cluster's genesis hash is {}",
            base58(&parsed.genesis_hash),
            base58(&cluster.genesis)
        );
    }
    let program = addr(&parsed.withdrawal.program_id);
    if program != cluster.program {
        bail!(
            "this approval is for program {program}, but the Shorlock program on this cluster is {}",
            cluster.program
        );
    }
    Ok(())
}

/// Sends a parsed approval. Checks only that it targets this cluster and program: whether
/// it is valid is the program's call, which simulation shows before any fee is paid.
fn submit_parsed(
    ctx: &Context,
    cluster: &Cluster,
    parsed: &Parsed,
    simulate: bool,
) -> Result<String> {
    check_target(cluster, parsed)?;
    let withdrawal = &parsed.withdrawal;
    let payer = ctx.fee_payer()?;
    let mint = addr(&withdrawal.mint);
    let recipient = addr(&withdrawal.recipient);
    let token_program = addr(&withdrawal.token_program);
    let mut instructions = Vec::with_capacity(2);
    if addr(&withdrawal.destination)
        == ix::associated_token_address(&recipient, &mint, &token_program)
    {
        instructions.push(ix::create_associated_token_account_idempotent(
            &payer.pubkey(),
            &recipient,
            &mint,
            &token_program,
        ));
    }
    instructions.push(ix::withdraw(withdrawal, &parsed.signature));
    let signature = tx::submit(
        &ctx.rpc,
        &payer,
        &instructions,
        &ctx.tx_config(cluster, CU_VAULT, simulate),
    )?;
    eprintln!(
        "withdrew {} of {mint} to {recipient} in transaction {signature}",
        format_amount(withdrawal.amount, parsed.withdrawal.decimals)
    );
    Ok(signature)
}

pub fn submit(ctx: &Context, path: &Path, simulate: bool) -> Result<()> {
    let parsed = Approval::read(path)?.parse()?;
    let signature = submit_parsed(ctx, &ctx.cluster()?, &parsed, simulate)?;
    println!("{signature}");
    Ok(())
}

pub fn withdraw(ctx: &Context, args: &TransferArgs) -> Result<()> {
    let key = ctx.vault_key()?;
    let cluster = ctx.cluster()?;
    let vault_address = vault::address(&cluster, &key);
    let approval = sign_withdrawal(ctx, &cluster, &key, &vault_address, args)?;
    let signature = submit_parsed(ctx, &cluster, &approval.parse()?, true)?;
    println!("{signature}");
    Ok(())
}

pub fn status(ctx: &Context, approval: Option<&Path>) -> Result<()> {
    match approval {
        Some(path) => approval_status(ctx, path),
        None => vault_status(ctx),
    }
}

fn vault_status(ctx: &Context) -> Result<()> {
    let key = ctx.vault_key()?;
    let cluster = ctx.cluster()?;
    let vault_address = vault::address(&cluster, &key);
    println!("cluster   {}", ctx.rpc.url());
    println!("program   {}", cluster.program);
    println!("vault     {vault_address}");
    println!("key hash  {}", base58(&key.fingerprint()));
    match vault::fetch(&ctx.rpc, &cluster.program, &vault_address)? {
        Some(vault) => {
            println!("state     created");
            println!("counter   {}", vault.header.counter);
        }
        None => println!("state     not created; `shorlock create` creates it"),
    }
    Ok(())
}

fn approval_status(ctx: &Context, path: &Path) -> Result<()> {
    let parsed = Approval::read(path)?.parse()?;
    let cluster = ctx.cluster()?;
    let withdrawal = &parsed.withdrawal;
    println!("vault        {}", addr(&withdrawal.vault));
    println!(
        "amount       {} of {}",
        format_amount(withdrawal.amount, parsed.withdrawal.decimals),
        addr(&withdrawal.mint)
    );
    println!("recipient    {}", addr(&withdrawal.recipient));
    println!("counter      {}", withdrawal.counter);
    println!("expiry slot  {}", withdrawal.expiry_slot);
    println!("status       {}", verdict(ctx, &cluster, &parsed)?);
    Ok(())
}

/// What the program would say about an approval right now, checked the way it checks.
fn verdict(ctx: &Context, cluster: &Cluster, parsed: &Parsed) -> Result<String> {
    if let Err(error) = check_target(cluster, parsed) {
        return Ok(format!("not for this cluster: {error}"));
    }
    let withdrawal = &parsed.withdrawal;
    let vault_address = addr(&withdrawal.vault);
    let Some(vault) = vault::fetch(&ctx.rpc, &cluster.program, &vault_address)? else {
        return Ok(format!("invalid: no vault at {vault_address}"));
    };
    let counter = vault.header.counter;
    if counter > withdrawal.counter {
        return Ok(format!(
            "spent: the vault's counter is {counter}, past the {} this approval was signed at",
            withdrawal.counter
        ));
    }
    if counter < withdrawal.counter {
        return Ok(format!(
            "not valid yet: {} earlier withdrawals must execute first",
            withdrawal.counter - counter
        ));
    }
    let slot = ctx.rpc.slot()?;
    if slot > withdrawal.expiry_slot {
        return Ok(format!(
            "expired at slot {} (now {slot})",
            withdrawal.expiry_slot
        ));
    }
    let recipient = addr(&withdrawal.recipient);
    let mint = addr(&withdrawal.mint);
    let destination = addr(&withdrawal.destination);
    match ctx
        .rpc
        .account(&destination)?
        .and_then(|account| token::parse_token_account(&account.data))
    {
        Some(account) if account.owner != recipient => {
            return Ok("invalid: the destination belongs to another wallet".to_owned());
        }
        Some(_) => {}
        None if destination
            != ix::associated_token_address(
                &recipient,
                &mint,
                &addr(&withdrawal.token_program),
            ) =>
        {
            return Ok("invalid: the destination token account does not exist".to_owned());
        }
        None => {}
    }
    if !key::verify_prepared(
        &vault.prepared_key,
        &withdrawal.digest::<HostSha256>(),
        &parsed.signature,
    ) {
        return Ok(
            "invalid: the signature does not match this withdrawal and vault key".to_owned(),
        );
    }
    let held = ctx
        .rpc
        .account(&addr(&withdrawal.source))?
        .and_then(|account| token::parse_token_account(&account.data))
        .map_or(0, |account| account.amount);
    if held < withdrawal.amount {
        return Ok(format!(
            "signed, but the vault holds only {}",
            format_amount(held, parsed.withdrawal.decimals)
        ));
    }
    Ok(format!(
        "ready: valid for {} more slots",
        withdrawal.expiry_slot - slot
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shorlock_interface::{SIGNATURE_LEN, TOKEN_PROGRAM_ID};

    const GENESIS: Hash = [8; 32];
    const PROGRAM: Address = Address::new_from_array([7; 32]);

    fn here() -> Cluster {
        Cluster {
            genesis: GENESIS,
            program: PROGRAM,
        }
    }

    fn approval(genesis_hash: Hash, program: Address) -> Parsed {
        Parsed {
            genesis_hash,
            withdrawal: Withdrawal {
                program_id: program.to_bytes(),
                vault: [1; 32],
                token_program: TOKEN_PROGRAM_ID,
                mint: [3; 32],
                source: [4; 32],
                destination: [5; 32],
                recipient: [6; 32],
                amount: 100,
                decimals: 6,
                counter: 0,
                expiry_slot: 1_000,
            },
            signature: [0x39; SIGNATURE_LEN],
        }
    }

    fn refusal(parsed: &Parsed) -> String {
        check_target(&here(), parsed).unwrap_err().to_string()
    }

    #[test]
    fn accepts_an_approval_for_this_cluster_and_program() {
        check_target(&here(), &approval(GENESIS, PROGRAM)).unwrap();
    }

    #[test]
    fn refuses_an_approval_for_another_cluster() {
        assert_eq!(
            refusal(&approval([9; 32], PROGRAM)),
            "this approval is for the cluster with genesis hash cGfHiC6Kgg3FpFZvgwGcswsCRtp4aBP2fzuXRQPizuN, but this cluster's genesis hash is YMN9Qj5jPNp7j14VPcML1B6xGgcPWVZUGLFU3Mnyfaf"
        );
    }

    #[test]
    fn refuses_an_approval_for_another_shorlock_program() {
        assert_eq!(
            refusal(&approval(GENESIS, Address::new_from_array([2; 32]))),
            "this approval is for program 8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR, but the Shorlock program on this cluster is US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx"
        );
    }
}
