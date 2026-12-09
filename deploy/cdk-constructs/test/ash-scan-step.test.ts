// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

import { Match } from 'aws-cdk-lib/assertions';
import { ASHInstallMode, ASHSeverityThreshold } from '../src';
import { ashBuildSpec, buildStep, synthesizeWithStep, SynthesizedAction } from './helpers';

/** Actions this step created, i.e. everything except the pipeline's own steps. */
function ashActions(actions: SynthesizedAction[]): SynthesizedAction[] {
  return actions.filter((a) => a.name.startsWith('SecurityScan'));
}

describe('unsharded scan', () => {
  test('yields exactly one action', () => {
    const { actions } = synthesizeWithStep({ shardCount: 1 });
    const mine = ashActions(actions);

    expect(mine).toHaveLength(1);
    expect(mine[0].name).toBe('SecurityScan');
  });

  test('emits no shard flags', () => {
    const { actions } = synthesizeWithStep({ shardCount: 1 });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands).not.toContain('--shard-index');
    expect(commands).not.toContain('--shard-count');
  });

  test('owns the verdict, so it fails on findings', () => {
    const { actions } = synthesizeWithStep({ shardCount: 1 });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands).toContain('--fail-on-findings');
    expect(commands).not.toContain('--no-fail-on-findings');
  });

  test('is the default when shardCount is omitted', () => {
    const { actions } = synthesizeWithStep({});

    expect(ashActions(actions)).toHaveLength(1);
  });

  test('creates one CodeBuild project for the scan', () => {
    const { template } = synthesizeWithStep({ shardCount: 1 });

    template.hasResourceProperties('AWS::CodeBuild::Project', {
      Source: Match.objectLike({
        BuildSpec: Match.stringLikeRegexp('ash scan'),
      }),
    });
  });
});

describe('sharded scan', () => {
  test('yields three shard actions plus one merge action', () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const mine = ashActions(actions);

    expect(mine.map((a) => a.name)).toEqual([
      'SecurityScanShard0',
      'SecurityScanShard1',
      'SecurityScanShard2',
      'SecurityScanMerge',
    ]);
  });

  test('shard actions carry zero-based indices 0, 1, 2 and the same count', () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const shards = ashActions(actions).filter((a) => a.name.includes('Shard'));

    expect(shards).toHaveLength(3);
    shards.forEach((shard, index) => {
      const commands = shard.commands.join('\n');
      expect(commands).toContain(`--shard-index "${index}"`);
      expect(commands).toContain('--shard-count "3"');
    });
  });

  test('every shard runs in parallel at the same run order', () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const shards = ashActions(actions).filter((a) => a.name.includes('Shard'));
    const runOrders = new Set(shards.map((a) => a.runOrder));

    expect(runOrders.size).toBe(1);
  });

  test('the merge action runs after every shard', () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const mine = ashActions(actions);
    const merge = mine.find((a) => a.name.endsWith('Merge'))!;
    const shards = mine.filter((a) => a.name.includes('Shard'));

    for (const shard of shards) {
      expect(merge.runOrder).toBeGreaterThan(shard.runOrder);
    }
  });

  test("the merge action's inputs are exactly the shard outputs", () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const mine = ashActions(actions);
    const merge = mine.find((a) => a.name.endsWith('Merge'))!;
    const shardOutputs = mine
      .filter((a) => a.name.includes('Shard'))
      .flatMap((a) => a.outputs);

    expect(shardOutputs).toHaveLength(3);
    expect(new Set(merge.inputs)).toEqual(new Set(shardOutputs));
  });

  test('the merge command reads one --results per shard output', () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const mine = ashActions(actions);
    const merge = mine.find((a) => a.name.endsWith('Merge'))!;
    const command = merge.commands.join('\n');
    const shardOutputs = mine
      .filter((a) => a.name.includes('Shard'))
      .flatMap((a) => a.outputs);

    expect(command).toMatch(/then ash results merge --results[\s\S]*else ash merge --results/);
    expect(command.match(/--results/g)).toHaveLength(6); // per shard, in both spellings (subject-probe.test.ts)

    // Each --results points at the CodeBuild directory for one shard artifact,
    // which is how the merge sees every shard's results and not just its own.
    for (const artifactName of shardOutputs) {
      expect(command).toContain(`--results "$CODEBUILD_SRC_DIR_${artifactName}"`);
    }
  });

  test('shards never gate, because a clean shard says nothing about the others', () => {
    const { actions } = synthesizeWithStep({ shardCount: 4 });
    const shards = ashActions(actions).filter((a) => a.name.includes('Shard'));

    expect(shards).toHaveLength(4);
    for (const shard of shards) {
      const commands = shard.commands.join('\n');
      expect(commands).toContain('--no-fail-on-findings');
    }
  });

  test('each shard writes to its own output directory', () => {
    const { actions } = synthesizeWithStep({ shardCount: 3 });
    const shards = ashActions(actions).filter((a) => a.name.includes('Shard'));

    const outputDirs = shards.map((shard) => {
      const match = shard.commands.join('\n').match(/--output-dir "([^"]+)"/);
      return match![1];
    });

    // ASH clears the output directory before scanning, so two shards sharing one
    // directory would delete each other's results.
    expect(new Set(outputDirs).size).toBe(3);
    expect(outputDirs).toEqual([
      '.ash/ash_output/shard-0',
      '.ash/ash_output/shard-1',
      '.ash/ash_output/shard-2',
    ]);
  });

  test('creates one CodeBuild project per shard plus one for the merge', () => {
    const { template } = synthesizeWithStep({ shardCount: 3 });
    const projects = template.findResources('AWS::CodeBuild::Project');
    // CDK prefixes logical ids with the construct path, so the step id appears
    // inside the id rather than at the start of it.
    const names = Object.keys(projects).filter((id) => id.includes('SecurityScan'));

    expect(names).toHaveLength(4);
    expect(names.filter((id) => id.includes('Shard'))).toHaveLength(3);
    expect(names.filter((id) => id.includes('Merge'))).toHaveLength(1);
  });
});

describe('shardCount validation', () => {
  test.each([0, -1, -10])('rejects %p', (shardCount) => {
    expect(() => buildStep({ shardCount })).toThrow(/at least 1/);
  });

  test.each([1.5, 2.0001])('rejects the non-integer %p', (shardCount) => {
    expect(() => buildStep({ shardCount })).toThrow(/whole number/);
  });

  test('rejects a count above the supported maximum', () => {
    expect(() => buildStep({ shardCount: 51 })).toThrow(/at most 50/);
  });

  test('accepts the boundary values 1 and 50', () => {
    expect(() => buildStep({ shardCount: 1 })).not.toThrow();
    expect(() => buildStep({ shardCount: 50 })).not.toThrow();
  });
});

describe('extraScanArguments', () => {
  test('passes unreserved arguments through', () => {
    const { actions } = synthesizeWithStep({
      extraScanArguments: ['--offline', '--verbose'],
    });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands).toContain('--offline --verbose');
  });

  test.each([
    '--shard-index',
    '--shard-count',
    '--fail-on-findings',
    '--no-fail-on-findings',
  ])('refuses %s, which would move the verdict', (argument) => {
    expect(() => buildStep({ extraScanArguments: [argument] })).toThrow(
      /cannot be passed through extraScanArguments/,
    );
  });

  test('refuses a reserved argument written with =', () => {
    expect(() => buildStep({ extraScanArguments: ['--shard-count=9'] })).toThrow(
      /cannot be passed through extraScanArguments/,
    );
  });

  test('a --source-dir names the directory scanned, once, the way the installed ASH does', () => {
    const { actions } = synthesizeWithStep({
      extraScanArguments: ['--source-dir', 'services/api'],
    });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands).toContain('ash scan fs services/api --output-dir');
    expect(commands).toContain('ash scan --source-dir services/api --output-dir');
    // ASH 3.9 refuses a second --source-dir beside the PATH, so there is none.
    expect(commands.match(/--source-dir/g)).toHaveLength(1);
  });

  test.each<[string[], string]>([
    // A name that starts with a dash is the same directory as ./NAME, which `ash scan
    // fs` does not read as an option. The reusable workflow rewrites it the same way.
    [['--source-dir', '-x'], './-x'],
    [['--source-dir=-x'], './-x'],
    // The space and quote forms: the word the shell makes is the one that is read.
    [['--source-dir', ' -x'], './-x'],
    [['--source-dir', '"-x"'], './"-x"'],
    [['--source-dir', "'-x'"], "./'-x'"],
    // A backslash is taken out as a quote is: `\-x` and `\-v` are the words `-x` and
    // `-v`, which `ash scan fs` would read as options (`-v` is --verbose).
    [['--source-dir', '\\-x'], './\\-x'],
    [['--source-dir', '\\-v'], './\\-v'],
    [['--source-dir=\\-x'], './\\-x'],
    // Two backslashes are one backslash in the name, which escapes nothing after it.
    [['--source-dir', 'services\\\\'], 'services\\\\'],
    // The directory is written once for each ASH spelling, so a quote it leaves open
    // would close in the other copy. These leave none open as the shell reads them: a
    // quote closed again, a quote a backslash escapes, a backslash inside quotes, a
    // quote of the other kind inside quotes, and command substitutions whose quotes
    // close. Each is written as it is.
    [['--source-dir', '"services/api"'], '"services/api"'],
    [['--source-dir', '\\"svc'], '\\"svc'],
    [['--source-dir', '"svc\\\\"'], '"svc\\\\"'],
    [['--source-dir', "'svc\\'"], "'svc\\'"],
    [['--source-dir', `"it's"`], `"it's"`],
    [['--source-dir', `'say "hi"'`], `'say "hi"'`],
    [['--source-dir', '`echo svc`/api'], '`echo svc`/api'],
    [['--source-dir', '"$(dirname "a/b")"'], '"$(dirname "a/b")"'],
    // `$'` is refused only where bash reads it as a quote: outside quotes, and not
    // after a backslash.
    [['--source-dir', `"$'svc'"`], `"$'svc'"`],
    [['--source-dir', "\\$'svc'"], "\\$'svc'"],
    // A line continuation is removed as the shell removes it, and inside single quotes
    // it is not one: the shell keeps the backslash and the line break there.
    [['--source-dir', 'services\\\n/api'], 'services\\\n/api'],
    [['--source-dir', "'-\\\n-verbose'"], "./'-\\\n-verbose'"],
    // One element, `--source-dir` and a single plain word.
    [['--source-dir services/api'], 'services/api'],
  ])('names the directory of %j as %s', (extraScanArguments, directory) => {
    const { actions } = synthesizeWithStep({ extraScanArguments });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands).toContain(`ash scan fs ${directory} --output-dir`);
    expect(commands).toContain(`ash scan --source-dir ${directory} --output-dir`);
    expect(commands.match(/--source-dir/g)).toHaveLength(1);
  });

  test.each<[string[], RegExp]>([
    [['--source-dir'], /needs a directory after it/],
    [['--source-dir='], /needs a directory after it/],
    [['--source-dir', ' '], /needs a directory after it/],
    [['--source-dir', '""'], /needs a directory after it/],
    [['--source-dir', '--verbose'], /reads as an option/],
    [['--source-dir', '"--verbose"'], /reads as an option/],
    [['--source-dir', '--'], /reads as an option/],
    // A backslash is taken out as a quote is: each of these is the word `--verbose`. A
    // backslash before a line break is a line continuation, which the shell drops.
    [['--source-dir', '\\--verbose'], /reads as an option/],
    [['--source-dir=\\--verbose'], /reads as an option/],
    [['--source-dir', '-\\-verbose'], /reads as an option/],
    [['--source-dir', '\\\n--verbose'], /reads as an option/],
    // The checks remove each line continuation first, as the shell does outside quotes
    // and inside double ones, so every check reads the word the shell makes: `-\` and a
    // line break before `-verbose` is `--verbose`, and before `-` it is `--`.
    [['--source-dir', '-\\\n-verbose'], /reads as an option/],
    [['--source-dir', '"-\\\n-verbose"'], /reads as an option/],
    [['--source-dir', '-\\\n-'], /reads as an option/],
    [['--source-dir', 'x --source\\\n-dir=y'], /holds another --source-dir/],
    // A backslash at the end would escape the space after the directory and join the
    // next option to it.
    [['--source-dir', 'services\\'], /ends in a backslash/],
    [['--source-dir=services\\'], /ends in a backslash/],
    // A quote left open would close in the other spelling's copy of the directory and
    // join the two commands into one; on an ASH older than 3.9 the step would then pass
    // without scanning. A quote is read as the shell reads it: a backslash escapes a
    // quote outside single quotes and inside double ones, a backslash inside single
    // quotes is itself, and a backtick inside double quotes opens a command
    // substitution.
    [['--source-dir', '"svc'], /leaves a double quote \("\) open/],
    [['--source-dir', "'svc"], /leaves a single quote \('\) open/],
    [["--source-dir='svc"], /leaves a single quote \('\) open/],
    [['--source-dir', '\\"svc"'], /leaves a double quote \("\) open/],
    [['--source-dir', '"services\\"'], /leaves a double quote \("\) open/],
    [['--source-dir', "'svc\\'x'"], /leaves a single quote \('\) open/],
    [['--source-dir', '`svc'], /leaves a backtick \(`\) open/],
    [['--source-dir', '"svc`'], /leaves a double quote \("\) open/],
    // bash reads $'...' as one quoted string and an sh without that quote reads a $ and
    // a single-quoted string, so the directory would depend on the shell.
    [['--source-dir', "$'svc\\'"], /holds \$' outside quotes/],
    [['--source-dir', "$'svc'"], /holds \$' outside quotes/],
    // The directory's own text holds a second --source-dir, which ASH 3.9 refuses
    // beside the PATH.
    [['--source-dir', 'x --source-dir=y'], /holds another --source-dir/],
    [['--source-dir=x --source-dir y'], /holds another --source-dir/],
    [['--offline --source-dir=services/api'], /an element of its own/],
    // One element that is more than `--source-dir` and one plain word.
    [['--source-dir services/api extra'], /an element of its own/],
    [['--source-dir "services/api"'], /an element of its own/],
    [['--source-dir $DIR'], /an element of its own/],
    [['--source-dir -x'], /an element of its own/],
  ])('refuses the --source-dir of %j', (extraScanArguments, message) => {
    expect(() => buildStep({ extraScanArguments })).toThrow(message);
    expect(() => buildStep({ extraScanArguments })).toThrow(/^ASHScanStep 'SecurityScan': /);
  });

  test.each<[string[], RegExp]>([
    // The other arguments are written once for each ASH spelling too, joined with
    // spaces, so a quote they leave open would close in the other copy as a directory's
    // would, and a `$'` outside quotes would depend on the shell.
    [['--log-level', '"INFO'], /extraScanArguments \[.*\] leave a double quote \("\) open/],
    [['--exclude', "'*.md"], /extraScanArguments \[.*\] leave a single quote \('\) open/],
    [['--log-level', '`INFO'], /extraScanArguments \[.*\] leave a backtick \(`\) open/],
    [
      ['--source-dir', 'services/api', '--log-level', '"INFO'],
      /extraScanArguments \["--log-level","\\"INFO"\] leave a double quote/,
    ],
    [['--exclude', "$'*.md'"], /extraScanArguments \[.*\] hold \$' outside quotes/],
  ])('refuses the extraScanArguments %j, which leave a quote open or depend on the shell', (extraScanArguments, message) => {
    expect(() => buildStep({ extraScanArguments })).toThrow(message);
    expect(() => buildStep({ extraScanArguments })).toThrow(/^ASHScanStep 'SecurityScan': /);
  });

  test('reads the other arguments as the command line joins them, so a later one may close a quote', () => {
    // A quote one element opens and the next one closes is one quoted word in the
    // command line, which names it once in each spelling.
    const { actions } = synthesizeWithStep({
      extraScanArguments: ['--exclude', '"a b', 'c"'],
    });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands.match(/--fail-on-findings --exclude "a b c"/g)).toHaveLength(2);
  });
});

describe('severityThreshold', () => {
  test('defaults to low', () => {
    const { actions } = synthesizeWithStep({});

    expect(ashActions(actions)[0].commands.join('\n')).toContain('--min-severity low');
  });

  test.each([
    [ASHSeverityThreshold.CRITICAL, 'critical'],
    [ASHSeverityThreshold.HIGH, 'high'],
    [ASHSeverityThreshold.MEDIUM, 'medium'],
    [ASHSeverityThreshold.LOW, 'low'],
    [ASHSeverityThreshold.NONE, 'none'],
  ])('renders %s as --min-severity %s on an unsharded scan', (threshold, expected) => {
    const { actions } = synthesizeWithStep({ severityThreshold: threshold });

    expect(ashActions(actions)[0].commands.join('\n')).toContain(
      `--min-severity ${expected}`,
    );
  });

  test('reaches the merge action when sharded, because merge owns the verdict', () => {
    const { actions } = synthesizeWithStep({
      shardCount: 3,
      severityThreshold: ASHSeverityThreshold.MEDIUM,
    });
    const merge = ashActions(actions).find((a) => a.name.endsWith('Merge'))!;

    expect(merge.commands.join('\n')).toContain('--min-severity medium');
  });

  test('is absent from shard commands, where it would have no effect', () => {
    const { actions } = synthesizeWithStep({
      shardCount: 3,
      severityThreshold: ASHSeverityThreshold.MEDIUM,
    });
    const shards = ashActions(actions).filter((a) => a.name.includes('Shard'));

    // On `ash scan`, --min-severity changes only that scan's exit code, and a
    // shard's exit code is discarded by design. Passing it to a shard would read
    // as if it set the floor while changing nothing; the floor goes to merge.
    expect(shards).toHaveLength(3);
    for (const shard of shards) {
      expect(shard.commands.join('\n')).not.toContain('--min-severity');
    }
  });

  test.each([
    ASHSeverityThreshold.CRITICAL,
    ASHSeverityThreshold.MEDIUM,
    ASHSeverityThreshold.NONE,
  ])('a non-default floor of %s is never silently dropped', (threshold) => {
    // The regression this guards: the floor used to go only to the shards, whose
    // exit codes are discarded, so a user asking for MEDIUM silently got whatever
    // the shards' recorded config said.
    const { actions } = synthesizeWithStep({ shardCount: 2, severityThreshold: threshold });
    const verdictAction = ashActions(actions).find((a) => a.name.endsWith('Merge'))!;

    expect(verdictAction.commands.join('\n')).toContain(`--min-severity ${threshold}`);
  });
});

describe('install modes', () => {
  test('PIP installs from the git repository, not by distribution name', () => {
    const { template } = synthesizeWithStep({ installMode: ASHInstallMode.PIP });
    const spec = ashBuildSpec(template);

    expect(spec.phases.install.commands.join('\n')).toContain(
      'pip install --no-cache-dir --disable-pip-version-check ' +
        '"git+https://github.com/awslabs/automated-security-helper.git@v3.8.0"',
    );
  });

  test('PIP pins the given git ref', () => {
    // A commit, not a release tag, and the choice is load bearing twice over.
    //
    // This test only proves anything if the ref differs from the default one
    // above, so naming the packaged version would make it pass whether or not
    // `version` ever reached the buildspec. And a release tag here is
    // indistinguishable, to anything reading the file as text, from an install
    // command a user pastes: the tree-wide pin walk in
    // tests/unit/test_agent_plugin_ash_version.py matches
    // `automated-security-helper.git@v<semver>` wherever it appears and cannot
    // tell a jest assertion from a real one, so a tag here either goes stale at
    // the next release or costs that guard an exemption covering the whole
    // file -- including the two live `@v3.7.0` pins it should keep watching.
    // A commit is unambiguous, and it covers the third ref kind `version`
    // documents; the default above already covers the tag case.
    const commit = '0123456789abcdef0123456789abcdef01234567';

    const { template } = synthesizeWithStep({
      installMode: ASHInstallMode.PIP,
      version: commit,
    });

    template.hasResourceProperties('AWS::CodeBuild::Project', {
      Source: Match.objectLike({
        BuildSpec: Match.stringLikeRegexp(
          `git\\+https://github.com/awslabs/automated-security-helper.git@${commit}`,
        ),
      }),
    });
  });

  test('PIP installs from a custom repository when given one', () => {
    const { template } = synthesizeWithStep({
      installMode: ASHInstallMode.PIP,
      sourceRepository: 'https://github.com/my-org/my-ash-fork.git',
      version: 'my-branch',
    });

    expect(ashBuildSpec(template).phases.install.commands.join('\n')).toContain(
      '"git+https://github.com/my-org/my-ash-fork.git@my-branch"',
    );
  });

  test('PREINSTALLED emits no install commands', () => {
    const { template } = synthesizeWithStep({
      installMode: ASHInstallMode.PREINSTALLED,
    });
    const projects = template.findResources('AWS::CodeBuild::Project');

    const scan = Object.entries(projects).find(([id]) => id.includes('SecurityScan'));
    expect(scan).toBeDefined();
    const spec = JSON.parse((scan![1] as any).Properties.Source.BuildSpec);

    expect(spec.phases.install.commands).toEqual([]);
    expect(spec.phases.build.commands.join('\n')).toContain('ash scan');
  });

  test('UVX resolves the git repository at scan time, installing nothing first', () => {
    const { template } = synthesizeWithStep({ installMode: ASHInstallMode.UVX });
    const spec = ashBuildSpec(template);

    expect(spec.phases.install.commands).toEqual([]);
    expect(spec.phases.build.commands.join('\n')).toContain(
      'uvx --from "git+https://github.com/awslabs/automated-security-helper.git@v3.8.0" ash scan',
    );
  });

  test('rejects a non-https repository at synth', () => {
    expect(() =>
      synthesizeWithStep({ sourceRepository: 'file:///etc/passwd' }),
    ).toThrow(/must be an https:\/\/ URL/);
  });

  test('rejects a ref containing shell metacharacters at synth', () => {
    expect(() => synthesizeWithStep({ version: 'main; rm -rf /' })).toThrow(
      /plain git ref/,
    );
  });

  test.each([
    ASHInstallMode.PIP,
    ASHInstallMode.UVX,
    ASHInstallMode.PREINSTALLED,
  ])('%s never installs ASH by distribution name', (installMode) => {
    // ASH is not published to PyPI. The name `automated-security-helper` there is
    // an unrelated placeholder package, so a name-based install would succeed,
    // leave no `ash` on PATH, and pull a third party's code into the scan
    // container. Every install has to name the git repository.
    const { template } = synthesizeWithStep({ installMode, shardCount: 2 });
    const projects = template.findResources('AWS::CodeBuild::Project');

    const specs = Object.entries(projects)
      .filter(([id]) => id.includes('SecurityScan'))
      .map(([, r]) => (r as any).Properties.Source.BuildSpec as string);

    expect(specs).toHaveLength(3);
    for (const spec of specs) {
      // A pip/uvx argument naming the distribution without a git+ prefix.
      expect(spec).not.toMatch(/(install|--from)\s+\\?"?automated-security-helper/);
      expect(spec).not.toMatch(/automated-security-helper==/);
      if (/pip install|uvx --from/.test(spec)) {
        expect(spec).toMatch(/git\+https:\/\//);
      }
    }
  });
});

describe('build environment', () => {
  test('defaults to an AWS-managed image, never a prebuilt ASH image', () => {
    const { template } = synthesizeWithStep({ shardCount: 2 });
    const projects = template.findResources('AWS::CodeBuild::Project');

    const images = Object.entries(projects)
      .filter(([id]) => id.includes('SecurityScan'))
      .map(([, resource]) => (resource as any).Properties.Environment.Image as string);

    // Assert the count first: a loop over an empty list would otherwise let this
    // test pass without checking a single image.
    expect(images).toHaveLength(3);
    for (const image of images) {
      // ASH publishes no image to any public registry, so the default has to be
      // a generic AWS-managed image that ASH is then installed into.
      expect(image).toMatch(/^aws\/codebuild\//);
      expect(image).not.toMatch(/ash/i);
    }
  });

  test('passes environment variables through to the project', () => {
    const { template } = synthesizeWithStep({
      environmentVariables: { ASH_OFFLINE: 'true' },
    });

    template.hasResourceProperties('AWS::CodeBuild::Project', {
      Environment: Match.objectLike({
        EnvironmentVariables: Match.arrayWith([
          Match.objectLike({ Name: 'ASH_OFFLINE', Value: 'true' }),
        ]),
      }),
    });
  });

  test('honours a custom output directory', () => {
    const { actions } = synthesizeWithStep({ outputDirectory: 'build/security' });
    const commands = ashActions(actions)[0].commands.join('\n');

    expect(commands).toContain('--output-dir "build/security"');
  });
});

describe('step wiring', () => {
  test('exposes the resolved configuration as readonly properties', () => {
    const step = buildStep({
      shardCount: 5,
      severityThreshold: ASHSeverityThreshold.MEDIUM,
      installMode: ASHInstallMode.UVX,
      outputDirectory: 'out',
    });

    expect(step.shardCount).toBe(5);
    expect(step.severityThreshold).toBe(ASHSeverityThreshold.MEDIUM);
    expect(step.installMode).toBe(ASHInstallMode.UVX);
    expect(step.outputDirectory).toBe('out');
  });

  test('declares a dependency on the input file set', () => {
    const step = buildStep({});

    expect(step.dependencyFileSets).toHaveLength(1);
  });

  test('rejects an input that produces no file set', () => {
    expect(
      () =>
        new (require('../src').ASHScanStep)('Broken', {
          input: { primaryOutput: undefined },
        }),
    ).toThrow(/does not produce a file set/);
  });
});
