use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read};
use wasmparser::{
    Dylink0Subsection, Encoding, ExternalKind, KnownCustom, Parser, Payload, TypeRef, Validator,
};

const MAX_WASM: u64 = 64 << 20;
const MAX_ICON: u64 = 256 << 10;
const MAX_SEMVER_JSON: u64 = 16 << 20;

#[derive(Deserialize)]
struct Query {
    requirement: String,
    versions: Vec<String>,
}

#[derive(Serialize)]
struct Answer {
    requirement: String,
    matches: Vec<bool>,
}

fn static_wasm_check(bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    Validator::new().validate_all(bytes)?;
    let mut dynamic_link_info = false;
    let mut guest_exports = [false; 3];
    for payload in Parser::new(0).parse_all(bytes) {
        match payload? {
            Payload::Version {
                encoding: Encoding::Component,
                ..
            } => {
                return Err("expected a core WebAssembly module".into());
            }
            Payload::CustomSection(section) if section.name() == "dylink.0" => {
                if dynamic_link_info {
                    return Err("duplicate dylink.0 section".into());
                }
                let KnownCustom::Dylink0(subsections) = section.as_known() else {
                    return Err("invalid dylink.0 section".into());
                };
                let mut memory_info = 0;
                for subsection in subsections {
                    if matches!(subsection?, Dylink0Subsection::MemInfo(_)) {
                        memory_info += 1;
                    }
                }
                if memory_info != 1 {
                    return Err("expected one dylink.0 memory record".into());
                }
                dynamic_link_info = true;
            }
            Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import?;
                    if !matches!(
                        (import.module, import.name, import.ty),
                        ("env", "memory", TypeRef::Memory(_))
                            | ("env", "__indirect_function_table", TypeRef::Table(_))
                            | (
                                "env",
                                "__stack_pointer" | "__memory_base" | "__table_base",
                                TypeRef::Global(_)
                            )
                            | ("env", _, TypeRef::Func(_))
                            | ("GOT.mem" | "GOT.func", _, TypeRef::Global(_))
                            | ("horizon", "host" | "host_reply", TypeRef::Func(_))
                    ) {
                        return Err("import does not match the Horizon WASM member ABI".into());
                    }
                }
            }
            Payload::ExportSection(section) => {
                for export in section {
                    let export = export?;
                    if export.kind == ExternalKind::Func {
                        for (slot, name) in guest_exports.iter_mut().zip([
                            "horizon_layout",
                            "horizon_in",
                            "horizon_hook",
                        ]) {
                            *slot |= export.name == name;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !dynamic_link_info || guest_exports.contains(&false) {
        return Err("missing Horizon shared-member metadata or guest exports".into());
    }
    Ok(())
}

fn semver_check() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    io::stdin()
        .take(MAX_SEMVER_JSON + 1)
        .read_to_end(&mut input)?;
    if input.len() as u64 > MAX_SEMVER_JSON {
        return Err("SemVer request exceeds size limit".into());
    }
    let queries: Vec<Query> = serde_json::from_slice(&input)?;
    let mut answers = Vec::with_capacity(queries.len());
    for query in queries {
        let requirement = VersionReq::parse(&query.requirement)?;
        let matches = query
            .versions
            .iter()
            .map(|value| Version::parse(value).map(|version| requirement.matches(&version)))
            .collect::<Result<_, _>>()?;
        answers.push(Answer {
            requirement: requirement.to_string(),
            matches,
        });
    }
    serde_json::to_writer(io::stdout(), &answers)?;
    Ok(())
}

fn check_icon() -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    io::stdin().take(MAX_ICON + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ICON {
        return Err("Horizon icon exceeds 256 KiB".into());
    }
    let mut decoder = png::Decoder::new(io::Cursor::new(bytes));
    decoder.set_limits(png::Limits { bytes: 4 << 20 });
    let mut image = decoder.read_info()?;
    let info = image.info();
    if info.width == 0 || info.width > 512 || info.width != info.height {
        return Err("Horizon icon must be square and at most 512 pixels".into());
    }
    let frames = info.animation_control.map_or(1, |control| {
        u64::from(control.num_frames) + u64::from(info.frame_control.is_none())
    });
    if !(1..=64).contains(&frames) {
        return Err("Horizon icon exceeds the Registry frame budget".into());
    }
    let mut frame = vec![0; image.output_buffer_size().ok_or("icon frame is too large")?];
    for _ in 0..frames {
        image.next_frame(&mut frame)?;
    }
    image.finish()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command] if command == "semver" => semver_check(),
        [command] if command == "png" => check_icon(),
        [command, path] if command == "wasm" => {
            let mut bytes = Vec::new();
            File::open(path)?
                .take(MAX_WASM + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_WASM {
                return Err("WASM member exceeds size limit".into());
            }
            static_wasm_check(&bytes)
        }
        _ => Err("usage: nclr-registry-validator wasm PATH | semver | png".into()),
    }
}
