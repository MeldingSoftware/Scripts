#!/bin/bash
# Melding Software | Unmelder for macOS
if [ "$(uname -s)" != Darwin ] || [ "$EUID" -eq 0 ]; then
    echo 'Run Unmelder as your signed-in macOS user without sudo.'
    exit 1
fi
exec /usr/bin/osascript -l JavaScript <<'JXA'
ObjC.import('AppKit')
var host = Application.currentApplication()
host.includeStandardAdditions = true
var fm = $.NSFileManager.defaultManager
var home = ObjC.unwrap($.NSHomeDirectory())
var ui = $.NSApplication.sharedApplication
ui.setActivationPolicy($.NSApplicationActivationPolicyAccessory)

function str(x) { return ObjC.unwrap(x) || '' }
function info(path) {
    var a = fm.attributesOfItemAtPathError(path, null)
    if (!a || !a.js) return null
    function val(k) { return ObjC.unwrap(a.objectForKey(k)) }
    return { type:val($.NSFileType), key:String(val($.NSFileSystemNumber)) + ':' + String(val($.NSFileSystemFileNumber)) }
}
function names(dir) {
    var a = fm.contentsOfDirectoryAtPathError(dir, null)
    return a && a.js ? ObjC.deepUnwrap(a) : []
}
function meta(path, key) {
    var d = $.NSDictionary.dictionaryWithContentsOfFile(path + '/Contents/Info.plist')
    if (!d || !d.js) return ''
    var v = str(d.objectForKey(key))
    return typeof v === 'string' ? v : ''
}
function running(id) {
    return $.NSRunningApplication.runningApplicationsWithBundleIdentifier(id).count > 0
}
function trash(path) {
    var err = Ref()
    if (!fm.trashItemAtURLResultingItemURLError($.NSURL.fileURLWithPath(path), null, err))
        throw Error(err[0] ? str(err[0].localizedDescription) : 'Trash unavailable.')
}
function size(path) {
    try {
        var quoted = "'" + path.split("'").join("'\\''") + "'"
        var kb = parseInt(host.doShellScript('/usr/bin/du -sk ' + quoted), 10)
        if (isFinite(kb)) return kb >= 1048576 ? (kb/1048576).toFixed(2)+' GiB' : (kb/1024).toFixed(1)+' MiB'
    } catch (_) {}
    return 'Size unavailable'
}
function alert(title, body, action, icon, view) {
    var a = $.NSAlert.alloc.init
    a.messageText = title
    a.informativeText = body
    if (icon) a.icon = $.NSWorkspace.sharedWorkspace.iconForFile(icon)
    if (view) a.accessoryView = view
    a.addButtonWithTitle(action ? 'Cancel' : 'OK')
    if (action) a.addButtonWithTitle(action)
    ui.activateIgnoringOtherApps(true)
    return a.runModal === 1001
}
function pick(labels) {
    ui.activateIgnoringOtherApps(true)
    var choice = host.chooseFromList(labels, {withTitle:'Unmelder', withPrompt:'Choose an app to review. Type its name to jump to it.',okButtonName:'Review',cancelButtonName:'Close'})
    return choice ? labels.indexOf(choice[0]) : -1
}
function review(rows) {
    var scroll = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(0,0,510,Math.min(280,rows.length*34)))
    var view = $.NSView.alloc.initWithFrame($.NSMakeRect(0,0,490,rows.length*34))
    scroll.hasVerticalScroller = true
    var buttons = rows.map(function(r,i){
        var b = $.NSButton.alloc.initWithFrame($.NSMakeRect(0,(rows.length-i-1)*34,488,32))
        b.setButtonType($.NSSwitchButton)
        b.title = r.label
        b.toolTip = r.path
        b.state = 0
        view.addSubview(b)
        return b
    })
    scroll.documentView = view
    if (!alert('App moved to Trash · Review possible leftovers',
        'These matches are under ~/Library. Support folders and containers may hold documents or shared data. Hover for full paths. Select only items you recognize.',
        'Review Selection',null,scroll)) return []
    return rows.filter(function(r,i){return buttons[i].state === 1})
}

// Never traverse a linked parent. Restrict targets to an explicit set of paths.
function directory(path) {
    var a = info(path)
    return a && a.type === 'NSFileTypeDirectory'
}
function clean(s) { return s && !/[\x00-\x1f\x7f\/\u202a-\u202e\u2066-\u2069]/.test(s) }
function identify(path) {
    var a = info(path)
    if (!a || !directory(path) || !directory(path+'/Contents')) return null
    var plist = info(path+'/Contents/Info.plist')
    if (!plist || plist.type !== 'NSFileTypeRegular') return null
    var id = meta(path,'CFBundleIdentifier')
    if (!/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(id) || /^com\.apple(\.|$)/i.test(id)) return null
    if (meta(path,'CFBundlePackageType') !== 'APPL') return null
    var name = path.split('/').pop().slice(0,-4)
    if (!clean(name)) return null
    var version = meta(path,'CFBundleShortVersionString')
    return {path:path, name:name, id:id, key:a.key, version:clean(version)?version:'—'}
}
function inventory() {
    var apps = []
    ;['/Applications',home+'/Applications'].forEach(function(dir){
        if (!directory(dir)) return
        names(dir).forEach(function(filename){
            if (!/^[^.].*\.app$/i.test(filename) || !clean(filename)) return
            var app = identify(dir+'/'+filename)
            if (app) apps.push(app)
        })
    })
    return apps.sort(function(a,b){return a.name.toLowerCase().localeCompare(b.name.toLowerCase())})
}
function same(a,b) { return b && a.key===b.key && a.id===b.id && a.path===b.path }
function candidates(app) {
    var rows = [], lib=home+'/Library', id=app.id
    if (!directory(lib)) return rows
    function add(dir, leaf, type) {
        if (!directory(lib+'/'+dir)) return
        var label=dir+'/'+leaf, path=lib+'/'+label, a=info(path)
        if (a && a.type===type) rows.push({label:label,path:path,key:a.key})
    }
    add('Preferences',id+'.plist','NSFileTypeRegular')
    ;['Caches','HTTPStorages','WebKit','Logs','Application Support','Containers'].forEach(function(dir){
        add(dir,id,'NSFileTypeDirectory')
    })
    add('Saved Application State',id+'.savedState','NSFileTypeDirectory')
    return rows
}
function shared(app) {
    return inventory().some(function(other){return other.id.toLowerCase()===app.id.toLowerCase()})
}
function removeApp(app) {
    if (running(app.id)) throw Error('Quit '+app.name+' and try again.')
    var message = app.path+'\n'+app.id+'\nVersion '+app.version+'  ·  '+size(app.path)+
        '\n\nIf the developer provides an uninstaller, use it instead. Removing a shared app affects everyone on this Mac. You can review leftover files separately.'
    if (!alert('Move '+app.name+' to Trash?',message,'Move to Trash',app.path)) return
    if (!directory(app.path.slice(0,app.path.lastIndexOf('/'))) || !same(app,identify(app.path)) || running(app.id))
        throw Error('The app changed or opened. Refresh and try again.')
    trash(app.path)
    if (shared(app) || running(app.id)) {
        alert('App moved to Trash','Another copy may use the same data. Library items were left in place.')
        return
    }
    var rows=candidates(app)
    if (!rows.length) {
        alert('App moved to Trash','No accessible exact matches were found in the checked Library folders.')
        return
    }
    var selected=review(rows)
    if (!selected.length) return
    if (!alert('Move '+selected.length+' selected item(s) to Trash?',selected.map(function(r){return r.path}).join('\n'),'Move to Trash')) return
    if (shared(app) || running(app.id)) throw Error('The app is present again. No Library items were moved.')
    var failed=[]
    selected.forEach(function(row){
        try {
            if (!candidates(app).some(function(x){return row.path===x.path && row.key===x.key}))
                throw Error('Item changed or is unavailable.')
            trash(row.path)
        } catch(e) {failed.push(row.label+' — '+e.message)}
    })
    alert('Unmelder', 'Library items moved to Trash: '+(selected.length-failed.length)+
        (failed.length?'\n\nLeft in place:\n'+failed.join('\n'):''))
}
function run() {
    while (true) {
        var apps=inventory()
        if (!apps.length) {alert('Unmelder','No eligible apps found in /Applications or ~/Applications.');return}
        var labels=apps.map(function(a,i){return a.name+'   ·   '+a.version+'   ·   '+(a.path.indexOf(home+'/')===0?'Personal':'Shared')+'   ['+(i+1)+']'})
        var index=pick(labels)
        if (index<0) return
        try { removeApp(apps[index]) }
        catch(e) {alert('Unmelder',e.message+'\n\nCheck the app and Trash before retrying. No forced removal was attempted.')}
    }
}
JXA
