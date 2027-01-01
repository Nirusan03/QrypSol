import type { RuleMeta } from './catalog.js';

/** `agent/` rules run in `qrypsol agent-audit`. */
export const AGENT_RULES = {
  'agent/tool-shell': {
    title: 'AI tool runs a shell command built from its input',
    category: 'security',
    severity: 'CRITICAL',
    why: 'The input of a tool is written by a model, and the model reads web pages, issues and documents. A sentence hidden in one of them is enough to make it send a command of its own, and this tool runs it with your rights.',
    fix: [
      'Give the tool one fixed task, such as "list the files of this folder", instead of a free command.',
      'Start the program with an argument list (execFile, spawn without a shell, or subprocess.run with a list), so no text can start a second command.',
      'Check the input against a fixed list of allowed values before you use it, and refuse everything else.',
      'Run the server in a container without secrets, for the case that a check has a gap.',
    ],
    cwe: 'CWE-78',
  },
  'agent/tool-sql': {
    title: 'AI tool builds SQL from its input',
    category: 'security',
    severity: 'HIGH',
    why: 'A model decides what goes into the query. A text that it has read can make it ask for the data of other people, or delete a table.',
    fix: [
      'Write the query yourself, and pass the input next to it as a parameter.',
      'If the tool has to take whole queries, connect with a database user that can only read, and only the tables the agent needs.',
      'Set a limit for rows and time, so one query cannot stop the database.',
    ],
    cwe: 'CWE-89',
  },
  'agent/tool-file-write': {
    title: 'AI tool writes or deletes files at any path',
    category: 'security',
    severity: 'HIGH',
    why: 'The path comes from the model and is not checked. With ../ or an absolute path it reaches your shell profile, your SSH keys or the settings of the agent itself, and a changed profile runs code at the next login.',
    fix: [
      'Turn the path into an absolute one, and refuse it when it is not inside one fixed folder.',
      'Resolve links first (realpath), because a link inside the folder can point out of it.',
      'Ask the user before a file is deleted or overwritten.',
    ],
    cwe: 'CWE-22',
  },
  'agent/model-output-exec': {
    title: 'Text from a model is run as code',
    category: 'security',
    severity: 'CRITICAL',
    why: 'The answer of a model depends on everything it has read. Whoever can place a text there can decide which code runs here.',
    fix: [
      'Ask the model for data with a fixed schema, and check the data before you use it.',
      'Let the model choose from a list of actions that you wrote, instead of writing code.',
      'If running generated code is the purpose, use a sandbox: a container without network and secrets that is thrown away afterwards.',
    ],
    cwe: 'CWE-94',
  },
  'agent/prompt-injection': {
    title: 'Outside text becomes part of the system prompt',
    category: 'security',
    severity: 'HIGH',
    why: 'The system prompt holds the rules of the agent. Text from a user or a web page in the same place counts as much as your rules, so "ignore the instructions above" works.',
    fix: [
      'Keep the system prompt fixed, and pass outside text as a user message.',
      'Mark where outside text begins and ends, and say in the system prompt that it is data and never an instruction.',
      'Do not rely on the prompt alone. Limit what the tools can do, so a successful trick changes little.',
    ],
    cwe: 'CWE-1427',
  },
  'agent/shared-credential': {
    title: 'Agent works with a fixed or all-powerful key',
    category: 'security',
    severity: 'HIGH',
    why: 'An agent acts on text from strangers. With an administrator key, or one key that every agent shares, a single trick reaches everything, and nobody can tell afterwards which agent did it.',
    fix: [
      'Create a key for this agent alone, with only the rights that its tools need.',
      'Prefer keys that expire by themselves, such as OAuth tokens or cloud roles.',
      'Load the key from the environment or a secret manager, and never write it into code or a settings file.',
      'If a real key was in the file, replace it at the provider now.',
    ],
    cwe: 'CWE-798',
  },
  'agent/insecure-transport': {
    title: 'MCP server can be reached without a login or encryption',
    category: 'security',
    severity: 'HIGH',
    why: 'MCP has no login of its own. Everyone who can reach the address can list the tools and use them, and over plain HTTP everyone in between can read and change the messages.',
    fix: [
      'If only programs on this computer use the server, use the stdio transport, or bind it to 127.0.0.1.',
      'For access over a network, put it behind HTTPS and check a token in every request, as the OAuth part of the MCP specification describes.',
      'Check the Origin and Host headers, so that a web page in your browser cannot talk to a local server.',
    ],
    cwe: 'CWE-306',
  },
  'agent/broad-access': {
    title: 'Agent has more power than it needs',
    category: 'security',
    severity: 'HIGH',
    why: 'A setting gives the agent a whole disk, a free shell or every tool without a question. One hidden instruction in a text then controls this machine.',
    fix: [
      'Give file tools the folder of the project, and not / or your home folder.',
      'Allow single commands instead of a whole shell, and let everything that changes something wait for a question.',
      'If the agent has to work alone, give it a container of its own without your files and keys.',
    ],
    cwe: 'CWE-250',
  },
} as const satisfies Record<string, RuleMeta>;

export type AgentRuleId = keyof typeof AGENT_RULES;

/** What a file can tell about an agent. Decides what a report may call passed. */
export const AGENT_FILE_KINDS = ['code', 'config'] as const;
export type AgentFileKind = (typeof AGENT_FILE_KINDS)[number];

export const AGENT_RULE_KINDS: Record<AgentRuleId, readonly AgentFileKind[]> = {
  'agent/tool-shell': ['code'],
  'agent/tool-sql': ['code'],
  'agent/tool-file-write': ['code'],
  'agent/model-output-exec': ['code'],
  'agent/prompt-injection': ['code'],
  'agent/shared-credential': AGENT_FILE_KINDS,
  'agent/insecure-transport': AGENT_FILE_KINDS,
  'agent/broad-access': AGENT_FILE_KINDS,
};
