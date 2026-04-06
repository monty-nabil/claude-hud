import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

/**
 * Naively split a shell command string into [file, ...args].
 * Handles quoted tokens (single and double quotes) and unquoted tokens.
 * Shell operators (|, ;, &, $()) are not supported — commands using them
 * will fail at execFile time rather than being executed as shell syntax.
 * This is intentional: execFile never spawns a shell, so metacharacters
 * in the command string are inert.
 */
function splitCommand(cmd: string): [string, string[]] | null {
  const tokens: string[] = [];
  let current = '';
  let i = 0;
  while (i < cmd.length) {
    const ch = cmd[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      while (i < cmd.length && cmd[i] !== quote) {
        current += cmd[i++];
      }
      i++; // skip closing quote
    } else if (ch === ' ' || ch === '\t') {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      i++;
    } else {
      current += ch;
      i++;
    }
  }
  if (current.length > 0) tokens.push(current);
  if (tokens.length === 0) return null;
  const [file, ...args] = tokens;
  return [file, args];
}

const MAX_BUFFER = 10 * 1024; // 10KB - plenty for a label
const MAX_LABEL_LENGTH = 50;
const TIMEOUT_MS = 3000;

const isDebug = process.env.DEBUG?.includes('claude-hud') ?? false;

function debug(message: string): void {
  if (isDebug) {
    console.error(`[claude-hud:extra-cmd] ${message}`);
  }
}

export interface ExtraLabel {
  label: string;
}

/**
 * Sanitize output to prevent terminal escape injection.
 * Strips ANSI escapes, OSC sequences, control characters, and bidi controls.
 */
export function sanitize(input: string): string {
  return input
    .replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, '') // CSI sequences
    .replace(/\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)/g, '') // OSC sequences
    .replace(/\x1B[@-Z\\-_]/g, '') // 7-bit C1 / ESC Fe
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '') // C0/C1 controls
    .replace(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\u206A-\u206F]/g, ''); // bidi
}

/**
 * Parse --extra-cmd argument from process.argv
 * Supports both: --extra-cmd "command" and --extra-cmd="command"
 */
export function parseExtraCmdArg(argv: string[] = process.argv): string | null {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];

    // Handle --extra-cmd=value syntax
    if (arg.startsWith('--extra-cmd=')) {
      const value = arg.slice('--extra-cmd='.length);
      if (value === '') {
        debug('Warning: --extra-cmd value is empty, ignoring');
        return null;
      }
      return value;
    }

    // Handle --extra-cmd value syntax
    if (arg === '--extra-cmd') {
      if (i + 1 >= argv.length) {
        debug('Warning: --extra-cmd specified but no value provided');
        return null;
      }
      const value = argv[i + 1];
      if (value === '') {
        debug('Warning: --extra-cmd value is empty, ignoring');
        return null;
      }
      return value;
    }
  }

  return null;
}

/**
 * Execute a command and parse JSON output expecting { label: string }
 * Returns null on any error (timeout, parse failure, missing label)
 *
 * SECURITY FIX (was HIGH/CWE-78): Previously used exec() which spawns a shell
 * and interprets metacharacters (;, |, $(), backticks). Now uses execFile()
 * with manual argument splitting — no shell is ever spawned, so shell
 * injection metacharacters in the command string are inert.
 *
 * Note: Commands using shell features (pipes, redirects, env expansion) must
 * be wrapped explicitly: --extra-cmd='bash -c "cmd1 | cmd2"'
 */
export async function runExtraCmd(cmd: string, timeout: number = TIMEOUT_MS): Promise<string | null> {
  const parsed = splitCommand(cmd);
  if (!parsed) {
    debug('Warning: --extra-cmd could not be parsed into tokens');
    return null;
  }
  const [file, args] = parsed;
  try {
    const { stdout } = await execFileAsync(file, args, {
      timeout,
      maxBuffer: MAX_BUFFER,
    });
    const data: unknown = JSON.parse(stdout.trim());
    if (
      typeof data === 'object' &&
      data !== null &&
      'label' in data &&
      typeof (data as ExtraLabel).label === 'string'
    ) {
      let label = sanitize((data as ExtraLabel).label);
      if (label.length > MAX_LABEL_LENGTH) {
        label = label.slice(0, MAX_LABEL_LENGTH - 1) + '…';
      }
      return label;
    }
    debug(`Command output missing 'label' field or invalid type: ${JSON.stringify(data)}`);
    return null;
  } catch (err) {
    if (err instanceof Error) {
      if (err.message.includes('TIMEOUT') || err.message.includes('killed')) {
        debug(`Command timed out after ${timeout}ms: ${cmd}`);
      } else if (err instanceof SyntaxError) {
        debug(`Failed to parse JSON output: ${err.message}`);
      } else {
        debug(`Command failed: ${err.message}`);
      }
    } else {
      debug(`Command failed with unknown error`);
    }
    return null;
  }
}
