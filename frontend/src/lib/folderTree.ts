/* Folderele ca arbore (3.13): `kolokat/project-x/nodes` se afişează ca trei niveluri cuibărite.
   Doar AFIŞARE: cine vede ce hotărăşte serverul (scope `folder` = exact, `subtree` = folderul şi
   subfolderele lui — INV-17). Segmentele goale (`/a`, `a//b`, date vechi) sunt sărite la afişare,
   ca un nume ciudat să nu nască un nod fără nume. */

/** segmentele de afişare ale unui folder: tăiate pe `/`, fără spaţii la margini, fără goluri */
export function folderSegments(folder: string | null | undefined): string[] {
  return (folder || '').split('/').map((s) => s.trim()).filter(Boolean)
}

/** calea canonică (cheia nodului): segmentele unite cu `/`; '' = fără folder */
export function folderPath(folder: string | null | undefined): string {
  return folderSegments(folder).join('/')
}

/** `a/b/c` → ['a', 'a/b', 'a/b/c']: fiecare strămoş, ca alegere pentru „folder şi subfoldere" */
export function folderAncestors(folder: string | null | undefined): string[] {
  const segs = folderSegments(folder)
  return segs.map((_, i) => segs.slice(0, i + 1).join('/'))
}

/** `folder` e chiar `root` sau sub el, pe SEGMENTE (`ab` nu e sub `a`) — oglinda de afişare a
    regulii serverului `authz.folder_in_subtree`. Serverul compară numele brut, deci pentru un
    nume vechi ciudat (`/a/b`) poate fi mai strict decât afişarea; niciodată mai larg. */
export function inSubtree(folder: string | null | undefined, root: string): boolean {
  const f = folderSegments(folder)
  const r = folderSegments(root)
  if (r.length === 0 || f.length < r.length) return false
  return r.every((s, i) => f[i] === s)
}

/** noul folder al unui host când nodul `from` se redenumeşte în `to` (subfolderele îl urmează);
    `null` = hostul nu e în arborele lui `from` */
export function renameInTree(folder: string | null | undefined, from: string, to: string): string | null {
  if (!inSubtree(folder, from)) return null
  const rest = folderSegments(folder).slice(folderSegments(from).length)
  return [...folderSegments(to), ...rest].join('/')
}

export interface FolderNode<T> {
  path: string             // calea completă, canonică ('' = fără folder)
  name: string             // ultimul segment
  depth: number            // 0 = nivelul de sus
  items: T[]               // hosturile DIRECT în acest folder
  children: FolderNode<T>[]
  total: number            // hosturile din tot subarborele
}

const byName = (a: string, b: string) => a.localeCompare(b)

/** Arborele folderelor, sortat alfabetic pe fiecare nivel. Hosturile fără folder ies într-un nod
    separat (`path` ''), pus la FINAL — altfel plutesc deasupra grupurilor şi par un bug. Ordinea
    hosturilor din `items` e cea primită (sortarea lor rămâne a apelantului). */
export function buildFolderTree<T>(items: T[], folderOf: (item: T) => string | null | undefined): FolderNode<T>[] {
  const root: FolderNode<T> = { path: '', name: '', depth: -1, items: [], children: [], total: 0 }
  const index = new Map<string, FolderNode<T>>()
  const loose: T[] = []
  for (const it of items) {
    const segs = folderSegments(folderOf(it))
    if (segs.length === 0) { loose.push(it); continue }
    let node = root
    for (let i = 0; i < segs.length; i++) {
      const path = segs.slice(0, i + 1).join('/')
      let next = index.get(path)
      if (!next) {
        next = { path, name: segs[i], depth: i, items: [], children: [], total: 0 }
        index.set(path, next)
        node.children.push(next)
      }
      next.total++
      node = next
    }
    node.items.push(it)
  }
  const sortRec = (n: FolderNode<T>) => {
    n.children.sort((a, b) => byName(a.name, b.name))
    n.children.forEach(sortRec)
  }
  sortRec(root)
  const out = root.children
  if (loose.length) out.push({ path: '', name: '', depth: 0, items: loose, children: [], total: loose.length })
  return out
}

export type TreeRow<T> =
  | { kind: 'folder'; node: FolderNode<T>; depth: number; collapsed: boolean }
  | { kind: 'item'; item: T; depth: number }

/** Rândurile de randat, în ordine: antetul fiecărui folder, apoi hosturile lui directe, apoi
    subfolderele. Un nod pliat îşi ascunde tot subarborele. */
export function treeRows<T>(nodes: FolderNode<T>[], collapsed: Record<string, boolean>): TreeRow<T>[] {
  const rows: TreeRow<T>[] = []
  const walk = (n: FolderNode<T>) => {
    const c = !!collapsed[n.path]
    rows.push({ kind: 'folder', node: n, depth: n.depth, collapsed: c })
    if (c) return
    for (const it of n.items) rows.push({ kind: 'item', item: it, depth: n.depth })
    n.children.forEach(walk)
  }
  nodes.forEach(walk)
  return rows
}

/** toate hosturile unui nod, cu subfolderele lui */
export function subtreeItems<T>(n: FolderNode<T>): T[] {
  return [...n.items, ...n.children.flatMap(subtreeItems)]
}
