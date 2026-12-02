import * as ts from 'typescript';

/** Parses TypeScript/JavaScript/JSX source text into a `ts.SourceFile`. */
export function parseSourceAst(
  filePath: string,
  content: string
): ts.SourceFile {
  const lower = filePath.toLowerCase();
  const scriptKind = lower.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : lower.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : lower.endsWith('.ts')
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;

  return ts.createSourceFile(
    filePath,
    content,
    ts.ScriptTarget.Latest,
    true,
    scriptKind
  );
}

/** Returns 1-based line, 1-based column, and trimmed line snippet for an AST node. */
export function getNodeLocation(
  sourceFile: ts.SourceFile,
  node: ts.Node,
  lines: readonly string[]
): { line: number; column: number; snippet: string } {
  const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const line = pos.line + 1;
  const column = pos.character + 1;
  const snippet = (lines[line - 1] ?? '').trim();
  return { line, column, snippet };
}

/** Extracts static string text when a node is a string literal or no-substitution template. */
export function getStaticStringValue(node: ts.Node | undefined): string | null {
  if (!node) {
    return null;
  }
  if (
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node)
  ) {
    return node.text;
  }
  return null;
}

/** Finds a JSX attribute by name on opening or self-closing JSX elements. */
export function getJsxAttribute(
  attributes: ts.JsxAttributes,
  attrName: string
): ts.JsxAttribute | undefined {
  for (const prop of attributes.properties) {
    if (
      ts.isJsxAttribute(prop) &&
      ts.isIdentifier(prop.name) &&
      prop.name.text === attrName
    ) {
      return prop;
    }
  }
  return undefined;
}

/** Unwraps a JSX attribute expression (`prop={expr}` -> `expr`). */
export function getJsxAttributeExpression(
  attr: ts.JsxAttribute | undefined
): ts.Expression | undefined {
  if (!attr?.initializer) {
    return undefined;
  }
  if (ts.isStringLiteral(attr.initializer)) {
    return attr.initializer;
  }
  if (ts.isJsxExpression(attr.initializer)) {
    return attr.initializer.expression;
  }
  return undefined;
}

/** Walks all AST nodes recursively. */
export function walkAst(
  node: ts.Node,
  visitor: (current: ts.Node) => void
): void {
  visitor(node);
  ts.forEachChild(node, (child) => walkAst(child, visitor));
}
