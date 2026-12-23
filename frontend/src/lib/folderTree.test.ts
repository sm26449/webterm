import { describe, expect, it } from 'vitest'
import { buildFolderTree, folderAncestors, folderPath, folderSegments, inSubtree, renameInTree, subtreeItems, treeRows } from './folderTree'

type H = { id: number; folder: string }
const hosts: H[] = [
  { id: 1, folder: 'kolokat/project-x/nodes' },
  { id: 2, folder: 'kolokat' },
  { id: 3, folder: 'kolokat/project-y' },
  { id: 4, folder: 'ab' },
  { id: 5, folder: '' },
  { id: 6, folder: 'a' },
  { id: 7, folder: 'kolokat/project-x' },
]

describe('folderSegments / folderPath', () => {
  it('splits on / and drops empty or blank parts', () => {
    expect(folderSegments('a/b/c')).toEqual(['a', 'b', 'c'])
    expect(folderSegments('/a//b/ ')).toEqual(['a', 'b'])
    expect(folderSegments(' a / b ')).toEqual(['a', 'b'])
    expect(folderSegments('')).toEqual([])
    expect(folderSegments(null)).toEqual([])
    expect(folderPath('/a//b/')).toBe('a/b')
  })
})

describe('inSubtree', () => {
  it('matches the folder itself and its descendants', () => {
    expect(inSubtree('a', 'a')).toBe(true)
    expect(inSubtree('a/b', 'a')).toBe(true)
    expect(inSubtree('a/b/c', 'a/b')).toBe(true)
  })
  it('is segment-wise: ab is not under a', () => {
    expect(inSubtree('ab', 'a')).toBe(false)
    expect(inSubtree('ab/c', 'a')).toBe(false)
  })
  it('does not match siblings, parents or an empty root', () => {
    expect(inSubtree('a/c', 'a/b')).toBe(false)
    expect(inSubtree('a', 'a/b')).toBe(false)
    expect(inSubtree('a', '')).toBe(false)
    expect(inSubtree('', '')).toBe(false)
  })
})

describe('folderAncestors / renameInTree', () => {
  it('lists every ancestor, top first', () => {
    expect(folderAncestors('a/b/c')).toEqual(['a', 'a/b', 'a/b/c'])
    expect(folderAncestors('')).toEqual([])
  })
  it('moves the whole subtree and leaves other folders alone', () => {
    expect(renameInTree('kolokat/project-x/nodes', 'kolokat', 'k2')).toBe('k2/project-x/nodes')
    expect(renameInTree('kolokat', 'kolokat', 'k2/sub')).toBe('k2/sub')
    expect(renameInTree('kolokat2', 'kolokat', 'k2')).toBeNull()
    expect(renameInTree('', 'kolokat', 'k2')).toBeNull()
  })
})

describe('buildFolderTree', () => {
  const tree = buildFolderTree(hosts, (h) => h.folder)
  it('nests by segment, sorts each level, puts loose hosts last', () => {
    expect(tree.map((n) => n.path)).toEqual(['a', 'ab', 'kolokat', ''])
    const k = tree[2]
    expect(k.items.map((h) => h.id)).toEqual([2])
    expect(k.children.map((n) => n.path)).toEqual(['kolokat/project-x', 'kolokat/project-y'])
    expect(k.children[0].children.map((n) => n.name)).toEqual(['nodes'])
    expect(k.children[0].children[0].depth).toBe(2)
  })
  it('counts the whole subtree', () => {
    const k = tree[2]
    expect(k.total).toBe(4)
    expect(subtreeItems(k).map((h) => h.id).sort()).toEqual([1, 2, 3, 7])
    expect(tree[3].total).toBe(1)
  })
  it('creates intermediate folders that hold no host directly', () => {
    const t = buildFolderTree([{ id: 1, folder: 'x/y/z' }], (h) => h.folder)
    expect(t[0].path).toBe('x')
    expect(t[0].items).toEqual([])
    expect(t[0].total).toBe(1)
  })
})

describe('treeRows', () => {
  const tree = buildFolderTree(hosts, (h) => h.folder)
  it('renders header, direct hosts, then subfolders', () => {
    const rows = treeRows(tree, {})
    const flat = rows.map((r) => r.kind === 'folder' ? 'F:' + r.node.path : 'H:' + r.item.id)
    expect(flat).toEqual(['F:a', 'H:6', 'F:ab', 'H:4', 'F:kolokat', 'H:2', 'F:kolokat/project-x', 'H:7',
      'F:kolokat/project-x/nodes', 'H:1', 'F:kolokat/project-y', 'H:3', 'F:', 'H:5'])
  })
  it('a collapsed folder hides its whole subtree', () => {
    const rows = treeRows(tree, { kolokat: true })
    const flat = rows.map((r) => r.kind === 'folder' ? 'F:' + r.node.path : 'H:' + r.item.id)
    expect(flat).toEqual(['F:a', 'H:6', 'F:ab', 'H:4', 'F:kolokat', 'F:', 'H:5'])
  })
})
