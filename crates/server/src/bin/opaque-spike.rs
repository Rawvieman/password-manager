use std::error::Error;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use opaque_ke::{
    CipherSuite, CredentialFinalization, CredentialRequest, RegistrationRequest,
    RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand::rngs::OsRng;

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = opaque_ke::ksf::Identity;
}

fn decode(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(B64.decode(text)?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = args
        .split_first()
        .ok_or("usage: opaque-spike <command> [arguments]")?;

    let output: Vec<u8> = match (command.as_str(), rest) {
        ("setup", []) => ServerSetup::<Suite>::new(&mut OsRng).serialize().to_vec(),

        ("register-start", [setup, user, request]) => {
            let setup = ServerSetup::<Suite>::deserialize(&decode(setup)?)?;
            let request = RegistrationRequest::<Suite>::deserialize(&decode(request)?)?;
            let result = ServerRegistration::start(&setup, request, user.as_bytes())?;
            result.message.serialize().to_vec()
        }

        ("register-finish", [upload]) => {
            let upload = RegistrationUpload::<Suite>::deserialize(&decode(upload)?)?;
            ServerRegistration::finish(upload).serialize().to_vec()
        }

        ("login-start", [setup, user, record, ke1]) => {
            let setup = ServerSetup::<Suite>::deserialize(&decode(setup)?)?;
            let record = ServerRegistration::<Suite>::deserialize(&decode(record)?)?;
            let ke1 = CredentialRequest::<Suite>::deserialize(&decode(ke1)?)?;
            let result = ServerLogin::start(
                &mut OsRng,
                &setup,
                Some(record),
                ke1,
                user.as_bytes(),
                ServerLoginParameters::default(),
            )?;
            println!("{}", B64.encode(result.message.serialize()));
            result.state.serialize().to_vec()
        }

        ("login-finish", [state, ke3]) => {
            let state = ServerLogin::<Suite>::deserialize(&decode(state)?)?;
            let ke3 = CredentialFinalization::<Suite>::deserialize(&decode(ke3)?)?;
            let result = state.finish(ke3, ServerLoginParameters::default())?;
            result.session_key.to_vec()
        }

        _ => return Err(format!("unknown command or wrong arguments: {}", args.join(" ")).into()),
    };

    print!("{}", B64.encode(output));
    Ok(())
}
