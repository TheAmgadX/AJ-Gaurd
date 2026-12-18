use zed_extension_api as zed;

struct AjGaurdExtension;

impl zed::Extension for AjGaurdExtension {
    fn new() -> Self {
        Self
    }

    fn language_server_command(
        &mut self,
        language_server_id: &zed::LanguageServerId,
        worktree: &zed::Worktree,
    ) -> zed::Result<zed::Command> {
        if let Ok(settings) =
            zed::settings::LspSettings::for_worktree(language_server_id.as_ref(), worktree)
            && let Some(binary) = settings.binary
            && let Some(path) = binary.path
        {
            return Ok(zed::Command {
                command: path,
                args: binary.arguments.unwrap_or_default(),
                env: binary.env.unwrap_or_default().into_iter().collect(),
            });
        }

        if let Some(path) = worktree.which("aj-gaurd-lsp") {
            return Ok(zed::Command {
                command: path,
                args: Vec::new(),
                env: Vec::new(),
            });
        }

        Err(
            "aj-gaurd-lsp binary not found in PATH. Run `cargo install --path crates/aj-gaurd-lsp` \
             or set `lsp.aj-gaurd.binary.path` in Zed settings."
                .to_string(),
        )
    }
}

zed::register_extension!(AjGaurdExtension);
