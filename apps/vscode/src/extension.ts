import { execFile } from "node:child_process";
import * as path from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";
import {
  UnfamiliarPromptController,
  buildModuleBrief,
  renderBriefHtml,
} from "./brief";
import {
  formatGutterHoverMarkdown,
  formatStatusBarText,
  formatStatusBarTooltip,
  gutterIconPath,
} from "./gutter";
import {
  loadIdeSnapshotFile,
  resolveModuleForFile,
  toWorkspaceRelativePath,
} from "./snapshot";
import type { FogLevel, IdeSnapshot, ModuleEvaluation } from "./types";
import { FoglineWasmEngine, defaultWasmPackagePath } from "./wasmEngine";

const execFileAsync = promisify(execFile);
const MUTED_MODULES_STATE_KEY = "fogline.mutedModules";

class FoglineExtensionController implements vscode.Disposable {
  private readonly disposables: vscode.Disposable[] = [];
  private readonly statusBar: vscode.StatusBarItem;
  private readonly decorationTypes: Record<FogLevel, vscode.TextEditorDecorationType>;
  private readonly promptController: UnfamiliarPromptController;
  private snapshot: IdeSnapshot | null = null;
  private wasmEngine: FoglineWasmEngine | null = null;
  private wasmError: string | null = null;
  private watcher: vscode.FileSystemWatcher | null = null;
  private briefPanel: vscode.WebviewPanel | null = null;

  constructor(private readonly context: vscode.ExtensionContext) {
    this.decorationTypes = {
      clear: vscode.window.createTextEditorDecorationType({
        gutterIconPath: vscode.Uri.file(gutterIconPath(context.extensionPath, "clear")),
        gutterIconSize: "contain",
      }),
      misty: vscode.window.createTextEditorDecorationType({
        gutterIconPath: vscode.Uri.file(gutterIconPath(context.extensionPath, "misty")),
        gutterIconSize: "contain",
      }),
      fog: vscode.window.createTextEditorDecorationType({
        gutterIconPath: vscode.Uri.file(gutterIconPath(context.extensionPath, "fog")),
        gutterIconSize: "contain",
      }),
    };

    const storedMuted = context.workspaceState.get<string[]>(MUTED_MODULES_STATE_KEY, []);
    this.promptController = new UnfamiliarPromptController(storedMuted);

    this.statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 10);
    this.statusBar.command = "fogline.showBrief";
    this.disposables.push(
      this.statusBar,
      this.decorationTypes.clear,
      this.decorationTypes.misty,
      this.decorationTypes.fog,
    );

    this.reloadWasm();
    this.reloadSnapshot();
    this.setupWatcher();

    this.disposables.push(
      vscode.window.onDidChangeActiveTextEditor((editor) => {
        void this.updateEditor(editor, true);
      }),
      vscode.workspace.onDidChangeConfiguration((event) => {
        if (event.affectsConfiguration("fogline.wasmPackagePath")) {
          this.reloadWasm();
        }
        if (event.affectsConfiguration("fogline.snapshotPath")) {
          this.reloadSnapshot();
          this.setupWatcher();
        }
        void this.updateEditor(vscode.window.activeTextEditor, false);
      }),
      vscode.commands.registerCommand("fogline.scanWorkspace", () => this.runLocalScan()),
      vscode.commands.registerCommand("fogline.showBrief", () => this.openBriefForActiveEditor()),
      vscode.commands.registerCommand("fogline.clearMutedModules", () => this.clearMutedModules()),
    );

    void this.updateEditor(vscode.window.activeTextEditor, false);
  }

  dispose(): void {
    this.watcher?.dispose();
    this.briefPanel?.dispose();
    for (const d of this.disposables) {
      d.dispose();
    }
  }

  private getConfig(): vscode.WorkspaceConfiguration {
    return vscode.workspace.getConfiguration("fogline");
  }

  private getWorkspaceRoot(): string | null {
    const folder = vscode.workspace.workspaceFolders?.[0];
    return folder ? folder.uri.fsPath : null;
  }

  private getSnapshotAbsolutePath(): string | null {
    const root = this.getWorkspaceRoot();
    if (!root) {
      return null;
    }
    const configured = this.getConfig().get<string>("snapshotPath", ".fogline/ide-snapshot.json");
    return path.resolve(root, configured);
  }

  private reloadWasm(): void {
    const override = this.getConfig().get<string>("wasmPackagePath", "").trim();
    const target = override || defaultWasmPackagePath(this.context.extensionPath);
    try {
      this.wasmEngine = FoglineWasmEngine.loadFromPath(target);
      this.wasmError = null;
    } catch (err) {
      this.wasmEngine = null;
      this.wasmError = (err as Error).message;
    }
  }

  private reloadSnapshot(): void {
    const snapPath = this.getSnapshotAbsolutePath();
    if (!snapPath) {
      this.snapshot = null;
      return;
    }
    try {
      this.snapshot = loadIdeSnapshotFile(snapPath);
    } catch (err) {
      this.snapshot = null;
      void vscode.window.showWarningMessage(
        `Fogline: failed to read snapshot (${(err as Error).message})`,
      );
    }
  }

  private setupWatcher(): void {
    this.watcher?.dispose();
    this.watcher = null;
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
      return;
    }
    const configured = this.getConfig().get<string>("snapshotPath", ".fogline/ide-snapshot.json");
    const pattern = new vscode.RelativePattern(folder, configured);
    const watcher = vscode.workspace.createFileSystemWatcher(pattern);
    const onChange = (): void => {
      this.reloadSnapshot();
      void this.updateEditor(vscode.window.activeTextEditor, false);
    };
    watcher.onDidCreate(onChange);
    watcher.onDidChange(onChange);
    watcher.onDidDelete(onChange);
    this.watcher = watcher;
  }

  private clearDecorations(editor: vscode.TextEditor): void {
    editor.setDecorations(this.decorationTypes.clear, []);
    editor.setDecorations(this.decorationTypes.misty, []);
    editor.setDecorations(this.decorationTypes.fog, []);
  }

  private evaluateDocument(document: vscode.TextDocument): ModuleEvaluation | null {
    if (document.uri.scheme !== "file") {
      return null;
    }
    if (!this.snapshot || !this.wasmEngine) {
      return null;
    }
    const root = this.getWorkspaceRoot();
    if (!root) {
      return null;
    }
    const rel = toWorkspaceRelativePath(root, document.uri.fsPath);
    if (!rel) {
      return null;
    }
    const mod = resolveModuleForFile(this.snapshot, rel);
    if (!mod) {
      return null;
    }
    return this.wasmEngine.evaluateModule(mod, this.snapshot.scoring_config);
  }

  private async updateEditor(
    editor: vscode.TextEditor | undefined,
    allowPrompt: boolean,
  ): Promise<void> {
    if (!editor) {
      this.statusBar.hide();
      return;
    }
    this.clearDecorations(editor);

    const evalResult = this.evaluateDocument(editor.document);
    if (!evalResult) {
      this.statusBar.hide();
      return;
    }

    const hoverMessage = new vscode.MarkdownString(formatGutterHoverMarkdown(evalResult));
    hoverMessage.isTrusted = false;
    const decoration: vscode.DecorationOptions = {
      range: new vscode.Range(0, 0, 0, 0),
      hoverMessage,
    };
    editor.setDecorations(this.decorationTypes[evalResult.fogLevel], [decoration]);

    this.statusBar.text = formatStatusBarText(evalResult);
    this.statusBar.tooltip = formatStatusBarTooltip(evalResult);
    this.statusBar.show();

    if (allowPrompt && this.getConfig().get<boolean>("promptOnUnfamiliar", true)) {
      const moduleRoot = evalResult.module.root_path;
      if (
        this.promptController.shouldPrompt(
          moduleRoot,
          evalResult.myScore,
          evalResult.expertThreshold,
        )
      ) {
        this.promptController.markOffered(moduleRoot);
        const choice = await vscode.window.showInformationMessage(
          `Unfamiliar module (${moduleRoot}): your score is ${evalResult.myScore.toFixed(2)} / θ ${evalResult.expertThreshold.toFixed(2)}. Open a 2-minute brief?`,
          "Open Brief",
          "Not Now",
          "Mute Module",
        );
        if (choice === "Open Brief") {
          this.showBriefPanel(evalResult);
        } else if (choice === "Mute Module") {
          this.promptController.muteModule(moduleRoot);
          await this.context.workspaceState.update(
            MUTED_MODULES_STATE_KEY,
            this.promptController.getMutedModules(),
          );
        } else if (choice === "Not Now") {
          this.promptController.markDismissed(moduleRoot);
        }
      }
    }
  }

  private showBriefPanel(evalResult: ModuleEvaluation): void {
    const repoName = this.snapshot?.repo_name ?? "repository";
    const brief = buildModuleBrief(repoName, evalResult);
    const html = renderBriefHtml(brief);

    if (!this.briefPanel) {
      this.briefPanel = vscode.window.createWebviewPanel(
        "foglineModuleBrief",
        `Fogline Brief: ${brief.rootPath}`,
        vscode.ViewColumn.Beside,
        {
          enableScripts: false,
          retainContextWhenHidden: false,
        },
      );
      this.briefPanel.onDidDispose(() => {
        this.briefPanel = null;
      });
    } else {
      this.briefPanel.title = `Fogline Brief: ${brief.rootPath}`;
      this.briefPanel.reveal(vscode.ViewColumn.Beside);
    }

    this.briefPanel.webview.html = html;
  }

  private async openBriefForActiveEditor(): Promise<void> {
    if (!this.wasmEngine) {
      void vscode.window.showWarningMessage(
        this.wasmError ?? "Fogline WASM engine is not loaded. Run `npm run build:wasm` in apps/vscode.",
      );
      return;
    }
    if (!this.snapshot) {
      void vscode.window.showInformationMessage(
        "No offline Fogline snapshot found. Run `Fogline: Scan Workspace Locally` first.",
      );
      return;
    }
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      void vscode.window.showInformationMessage("Open a file inside a module to view its brief.");
      return;
    }
    const evalResult = this.evaluateDocument(editor.document);
    if (!evalResult) {
      void vscode.window.showInformationMessage(
        "The active file does not belong to a module in the local Fogline snapshot.",
      );
      return;
    }
    this.showBriefPanel(evalResult);
  }

  private async runLocalScan(): Promise<void> {
    const root = this.getWorkspaceRoot();
    if (!root) {
      void vscode.window.showWarningMessage("Open a workspace folder before running a Fogline scan.");
      return;
    }
    const cli = this.getConfig().get<string>("cliPath", "fogline").trim() || "fogline";
    try {
      await execFileAsync(cli, ["scan", root, "--ide-snapshot"], {
        cwd: root,
        windowsHide: true,
      });
      this.reloadSnapshot();
      await this.updateEditor(vscode.window.activeTextEditor, false);
      void vscode.window.showInformationMessage(
        "Fogline: offline workspace scan complete (.fogline/ide-snapshot.json updated).",
      );
    } catch (err) {
      void vscode.window.showErrorMessage(
        `Fogline: local scan failed (${(err as Error).message}). Ensure \`${cli}\` is installed.`,
      );
    }
  }

  private async clearMutedModules(): Promise<void> {
    this.promptController.clearMuted();
    await this.context.workspaceState.update(MUTED_MODULES_STATE_KEY, []);
    void vscode.window.showInformationMessage("Fogline: cleared muted module brief prompts.");
  }
}

export function activate(context: vscode.ExtensionContext): void {
  context.subscriptions.push(new FoglineExtensionController(context));
}

export function deactivate(): void {
  // All resources are disposed via context.subscriptions.
}
