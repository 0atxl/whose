// Embed the same fixed icon catalog and palette as the web dashboard.
use std::{env, fs, path::PathBuf};
fn main() {
    let web = PathBuf::from("../src/web");
    println!("cargo:rerun-if-changed=../src/web");
    let mut code =
        String::from("fn artwork(name:&str)->Option<(ImageFormat,&'static [u8])>{match name {");
    for file in fs::read_dir(web.join("icons")).unwrap() {
        let path = file.unwrap().path();
        let format = match path.extension().and_then(|e| e.to_str()) {
            Some("svg") => "Svg",
            Some("png") => "Png",
            _ => continue,
        };
        code += &format!(
            "{:?}=>Some((ImageFormat::{format},include_bytes!({:?}))),",
            path.file_stem().unwrap(),
            path.canonicalize().unwrap()
        );
    }
    code += "_=>None}}\n";
    let css = fs::read_to_string(web.join("dashboard.css")).unwrap();
    let mut fields = String::new();
    let mut colors = String::new();
    for line in css
        .lines()
        .filter(|l| l.trim().starts_with("--") && l.contains(": light-dark(#"))
    {
        let (name, pair) = line.trim().split_once(": light-dark(").unwrap();
        let name = name[2..].replace('-', "_");
        let (light, dark) = pair.trim_end_matches(");").split_once(", ").unwrap();
        fields += &format!("{name}:u32,");
        colors += &format!(
            "{name}:if dark {{0x{}}} else {{0x{}}},",
            &dark[1..],
            &light[1..]
        );
    }
    code+=&format!("#[derive(Clone,Copy)] struct Theme{{{fields}}} fn theme(dark:bool)->Theme{{Theme{{{colors}}}}}");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("assets.rs"),
        code,
    )
    .unwrap();
}
