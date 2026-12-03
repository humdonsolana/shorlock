use crate::{
    cluster::{self, Cluster},
    commands,
    config::{self, Paths},
    key::VaultKey,
    rpc::{parse_address, Rpc},
    tx::TxConfig,
};
use anyhow::{anyhow, Result};
use clap::{Args, Parser, Subcommand};
use solana_address::Address;
use solana_keypair::{read_keypair_file, Keypair};
use std::path::PathBuf;

/// Shorlock: a Solana token vault where every withdrawal needs a Falcon-512 signature over
/// the exact transfer. No admin, no upgrade key, no bypass.
#[derive(Parser, Debug)]
#[command(name = "shorlock", version)]
pub struct Cli {
    /// Cluster: mainnet, devnet, localnet, or an RPC URL
    #[arg(
        long,
        short = 'u',
        global = true,
        env = "SHORLOCK_URL",
        default_value = "devnet",
        value_parser = config::resolve_url
    )]
    pub url: String,
    /// Address of the Shorlock program on this cluster [default: the cluster's known deployment]
    #[arg(
        long,
        global = true,
        env = "SHORLOCK_PROGRAM_ID",
        value_name = "ADDRESS",
        value_parser = parse_address
    )]
    pub program_id: Option<Address>,
    /// Solana keypair that pays fees and owns the tokens you deposit [default: ~/.config/solana/id.json]
    #[arg(
        long,
        short = 'k',
        global = true,
        env = "SHORLOCK_KEYPAIR",
        value_name = "PATH"
    )]
    pub keypair: Option<PathBuf>,
    /// Directory holding your vault key, vault-key.json [default: ~/.config/shorlock]
    #[arg(long, global = true, env = "SHORLOCK_CONFIG_DIR", value_name = "DIR")]
    pub config_dir: Option<PathBuf>,
    /// Priority fee, in micro-lamports per compute unit
    #[arg(long, global = true, value_name = "MICRO_LAMPORTS")]
    pub priority_fee: Option<u64>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Generate your Falcon-512 vault key and save it in the config directory
    Keygen,
    /// Print the Shorlock program ID this client uses on this cluster
    ProgramId,
    /// Print your vault's address on this cluster
    Address,
    /// Create your vault on this cluster; the fee payer pays its rent
    Create,
    /// Move tokens from the fee payer's wallet into your vault
    Deposit {
        /// Token mint
        mint: String,
        /// Amount in tokens, for example 1.5
        amount: String,
    },
    /// List the tokens your vault holds
    Balance,
    /// Sign one withdrawal as an approval file anyone can submit
    Approve(ApproveArgs),
    /// Submit an approval; the fee payer pays the fee and gains nothing else
    Submit {
        /// Approval file written by `shorlock approve`
        approval: PathBuf,
        /// Send without simulating first, so a rejected withdrawal fails on chain (and pays its fee)
        #[arg(long)]
        skip_preflight: bool,
    },
    /// Approve and submit in one step, paying the fee yourself
    Withdraw(TransferArgs),
    /// Show your vault, or check an approval against the chain
    Status {
        /// Approval file to check instead
        #[arg(long, value_name = "FILE")]
        approval: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
pub struct TransferArgs {
    /// Token mint
    pub mint: String,
    /// Amount in tokens, for example 1.5
    pub amount: String,
    /// Wallet that receives the tokens, in its associated token account
    pub recipient: String,
    /// Slots until the approval expires; a slot is about 0.4 seconds
    #[arg(long, default_value_t = 600, value_name = "SLOTS")]
    pub expires_in: u64,
    /// Vault token account to pay from [default: the vault's associated token account]
    #[arg(long, value_name = "ADDRESS")]
    pub source: Option<String>,
}

#[derive(Args, Debug)]
pub struct ApproveArgs {
    #[command(flatten)]
    pub transfer: TransferArgs,
    /// Sign for this vault instead of yours; the program rejects any key but the vault's
    #[arg(long, value_name = "ADDRESS")]
    pub vault: Option<String>,
    /// Write the approval to this new file instead of standard output
    #[arg(long, short = 'o', value_name = "FILE")]
    pub out: Option<PathBuf>,
}

/// What every command shares: the cluster, the config directory and the fee payer.
pub struct Context {
    pub rpc: Rpc,
    pub paths: Paths,
    keypair: Option<PathBuf>,
    program_id: Option<Address>,
    priority_fee: Option<u64>,
}

impl Context {
    /// Reads the cluster's genesis hash and resolves the Shorlock program to use there.
    pub fn cluster(&self) -> Result<Cluster> {
        let genesis = self.rpc.genesis_hash()?.to_bytes();
        Ok(Cluster {
            genesis,
            program: cluster::resolve_program(&genesis, self.program_id)?,
        })
    }

    pub fn fee_payer(&self) -> Result<Keypair> {
        let path = match &self.keypair {
            Some(path) => path.clone(),
            None => config::default_keypair()?,
        };
        read_keypair_file(&path)
            .map_err(|error| anyhow!("cannot read keypair {}: {error}", path.display()))
    }

    pub fn vault_key(&self) -> Result<VaultKey> {
        VaultKey::load(&self.paths.key())
    }

    pub fn tx_config(
        &self,
        cluster: &Cluster,
        compute_unit_limit: u32,
        simulate: bool,
    ) -> TxConfig {
        TxConfig {
            compute_unit_limit: Some(compute_unit_limit),
            priority_fee: self.priority_fee,
            simulate,
            shorlock: cluster.program,
        }
    }
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let ctx = Context {
        rpc: Rpc::new(cli.url),
        paths: Paths::new(cli.config_dir)?,
        keypair: cli.keypair,
        program_id: cli.program_id,
        priority_fee: cli.priority_fee,
    };
    match cli.command {
        Command::Keygen => commands::keygen(&ctx),
        Command::ProgramId => commands::program_id(&ctx),
        Command::Address => commands::address(&ctx),
        Command::Create => commands::create(&ctx),
        Command::Deposit { mint, amount } => commands::deposit(&ctx, &mint, &amount),
        Command::Balance => commands::balance(&ctx),
        Command::Approve(args) => commands::approve(&ctx, &args),
        Command::Submit {
            approval,
            skip_preflight,
        } => commands::submit(&ctx, &approval, !skip_preflight),
        Command::Withdraw(args) => commands::withdraw(&ctx, &args),
        Command::Status { approval } => commands::status(&ctx, approval.as_deref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_a_full_approve() {
        let cli = Cli::try_parse_from([
            "shorlock",
            "-u",
            "localnet",
            "approve",
            "So11111111111111111111111111111111111111112",
            "1.5",
            "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T",
            "--expires-in",
            "30",
            "-o",
            "approval.json",
        ])
        .unwrap();
        assert_eq!(cli.url, config::LOCALNET_URL);
        let Command::Approve(args) = cli.command else {
            panic!("not approve");
        };
        assert_eq!(args.transfer.amount, "1.5");
        assert_eq!(args.transfer.expires_in, 30);
        assert_eq!(args.out, Some(PathBuf::from("approval.json")));
        assert_eq!(args.vault, None);
    }

    #[test]
    fn defaults_to_devnet_and_ten_minutes() {
        let cli = Cli::try_parse_from(["shorlock", "withdraw", "m", "1", "r"]).unwrap();
        if std::env::var_os("SHORLOCK_URL").is_none() {
            assert_eq!(cli.url, config::DEVNET_URL);
        }
        let Command::Withdraw(args) = cli.command else {
            panic!("not withdraw");
        };
        assert_eq!(args.expires_in, 600);
        assert!(Cli::try_parse_from(["shorlock", "-u", "nowhere", "balance"]).is_err());
    }

    #[test]
    fn parses_a_program_id_before_or_after_the_command() {
        let program = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
        for args in [
            ["shorlock", "--program-id", program, "status"],
            ["shorlock", "status", "--program-id", program],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(cli.program_id, Some(Address::from_str_const(program)));
        }
        assert!(Cli::try_parse_from(["shorlock", "--program-id", "nowhere", "status"]).is_err());
    }
}
