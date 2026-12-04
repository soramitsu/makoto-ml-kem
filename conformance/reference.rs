//! Independent deterministic ML-KEM-768 reference using Iroha's RustCrypto crate.
use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed,
    TryKeyInit,
};
use std::io::{self, Read, Write};

fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut op = [0];
    while input.read(&mut op)? != 0 {
        match op[0] {
            1 => {
                let dk =
                    DecapsulationKey::<MlKem768>::from_seed(Seed::from(read::<64>(&mut input)?));
                output.write_all(&dk.encapsulation_key().to_bytes())?;
            }
            2 => {
                let ek = read::<1184>(&mut input)?;
                let msg = B32::from(read::<32>(&mut input)?);
                if let Ok(key) = EncapsulationKey::<MlKem768>::new_from_slice(&ek) {
                    let (c, k) = key.encapsulate_deterministic(&msg);
                    output.write_all(&[1])?;
                    output.write_all(&c)?;
                    output.write_all(&k)?;
                } else {
                    output.write_all(&[0])?;
                }
            }
            3 => {
                let dk =
                    DecapsulationKey::<MlKem768>::from_seed(Seed::from(read::<64>(&mut input)?));
                let c = Ciphertext::<MlKem768>::from(read::<1088>(&mut input)?);
                output.write_all(&dk.decapsulate(&c))?;
            }
            _ => return Err(io::Error::other("unknown case")),
        }
    }
    Ok(())
}
