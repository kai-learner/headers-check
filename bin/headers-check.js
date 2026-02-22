#!/usr/bin/env node
'use strict';

// chalk v5 is ESM-only — use dynamic import
async function main() {
  const { default: chalk } = await import('chalk');
  const { checkUrl } = require('../src/checker.js');

  const args = process.argv.slice(2);
  const jsonMode = args.includes('--json');
  const targets = args.filter((a) => !a.startsWith('--'));

  if (targets.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(`
${chalk.bold('headers-check')} — instant security header audit

${chalk.bold('Usage:')}
  npx headers-check <url> [options]
  headers-check example.com
  headers-check https://example.com --json

${chalk.bold('Options:')}
  --json    Output results as JSON
  --help    Show this help

${chalk.bold('Examples:')}
  npx headers-check example.com
  npx headers-check https://api.example.com --json
`);
    process.exit(0);
  }

  let exitCode = 0;

  for (const target of targets) {
    try {
      const result = await checkUrl(target);

      if (jsonMode) {
        console.log(JSON.stringify(result, null, 2));
        continue;
      }

      printResult(result, chalk);

      if (result.missing.some((r) => r.severity === 'HIGH')) exitCode = 1;
    } catch (err) {
      console.error(chalk.red(`\n✗ Failed to check ${target}: ${err.message}\n`));
      exitCode = 1;
    }
  }

  process.exit(exitCode);
}

function printResult(result, chalk) {
  const gradeColor =
    result.grade === 'A+' || result.grade === 'A'
      ? chalk.green
      : result.grade === 'B'
      ? chalk.yellow
      : result.grade === 'C'
      ? chalk.yellow
      : chalk.red;

  const bar = makeBar(result.score, chalk);

  console.log('\n' + chalk.bold('━'.repeat(60)));
  console.log(chalk.bold(`  Security Header Audit`));
  console.log(`  ${chalk.cyan(result.url)}`);
  console.log(chalk.bold('━'.repeat(60)));
  console.log(`\n  Score: ${bar} ${gradeColor.bold(result.grade)} (${result.score}/100)\n`);

  const severityIcon = { HIGH: '🔴', MEDIUM: '🟡', LOW: '🔵', INFO: '⚪' };
  const severityColor = {
    HIGH: chalk.red,
    MEDIUM: chalk.yellow,
    LOW: chalk.blue,
    INFO: chalk.gray,
  };

  for (const r of result.results) {
    const sc = severityColor[r.severity];
    const icon = severityIcon[r.severity];

    if (!r.present) {
      console.log(`  ${chalk.red('✗')} ${chalk.bold(r.name)}`);
      console.log(`    ${sc(r.severity)} ${chalk.gray('— ' + r.description)}`);
      console.log(`    ${chalk.dim('Fix:')} ${chalk.green(r.fix)}`);
      console.log();
    } else if (r.warnings.length > 0) {
      console.log(`  ${chalk.yellow('⚠')} ${chalk.bold(r.name)}`);
      console.log(`    ${chalk.dim('Value:')} ${chalk.white(r.value)}`);
      for (const w of r.warnings) {
        console.log(`    ${chalk.yellow('›')} ${w}`);
      }
      console.log();
    } else {
      console.log(`  ${chalk.green('✓')} ${chalk.bold(r.name)} ${chalk.dim('— ' + r.value)}`);
    }
  }

  console.log(chalk.bold('━'.repeat(60)));

  const missing = result.missing.filter((r) => r.severity !== 'INFO');
  if (missing.length === 0 && result.warned.length === 0) {
    console.log(chalk.green.bold('\n  All critical headers present and well-configured. ✓\n'));
  } else {
    if (missing.length > 0) {
      const highs = missing.filter((r) => r.severity === 'HIGH');
      const meds = missing.filter((r) => r.severity === 'MEDIUM');
      const lows = missing.filter((r) => r.severity === 'LOW');
      const parts = [];
      if (highs.length) parts.push(chalk.red(`${highs.length} HIGH`));
      if (meds.length) parts.push(chalk.yellow(`${meds.length} MEDIUM`));
      if (lows.length) parts.push(chalk.blue(`${lows.length} LOW`));
      console.log(`\n  Missing: ${parts.join(', ')}`);
    }
    if (result.warned.length > 0) {
      console.log(chalk.yellow(`  Misconfigured: ${result.warned.length} header(s) with warnings`));
    }
    console.log();
  }
}

function makeBar(score, chalk) {
  const filled = Math.round(score / 5);
  const empty = 20 - filled;
  const color = score >= 80 ? chalk.green : score >= 60 ? chalk.yellow : chalk.red;
  return color('[' + '█'.repeat(filled) + '░'.repeat(empty) + ']');
}

main().catch((err) => {
  console.error('Fatal:', err.message);
  process.exit(1);
});
