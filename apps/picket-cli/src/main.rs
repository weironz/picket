use clap::Parser;
use picket_cli::{PicketCli, execute};

#[tokio::main]
async fn main() {
    let cli = PicketCli::parse();
    match execute(cli).await {
        Ok(output) => {
            if !output.is_empty() {
                print!("{output}");
                if !output.ends_with('\n') {
                    println!();
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}
