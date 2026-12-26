import type { ScriptDetail } from './types.ts';
import { scanAeScript } from './static-scanner.ts';

const KINETIC_TITLE_SOURCE = `#target aftereffects
// Kinetic Title Studio — 带交互面板与动态关键帧的 AE 脚本示例
(function buildKineticTitlePanel(thisObj) {
  var win = (thisObj instanceof Panel)
    ? thisObj
    : new Window("palette", "Kinetic Title Studio v1.2", undefined, { resizeable: true });
  win.orientation = "column";
  win.alignChildren = ["fill", "top"];
  win.spacing = 10;
  win.margins = 12;

  var header = win.add("statictext", undefined, "快速生成带动态装饰条的片头标题合成");

  var textPanel = win.add("panel", undefined, "标题文案设置");
  textPanel.orientation = "column";
  textPanel.alignChildren = ["fill", "top"];
  textPanel.spacing = 6;

  var row1 = textPanel.add("group");
  row1.orientation = "row";
  row1.add("statictext", undefined, "主标题:");
  var titleInput = row1.add("edittext", undefined, "AE SCRIPT HUB");
  titleInput.preferredSize = [180, 24];

  var row2 = textPanel.add("group");
  row2.orientation = "row";
  row2.add("statictext", undefined, "副标题:");
  var subInput = row2.add("edittext", undefined, "EDGE SANDBOX & LIVE PREVIEW");
  subInput.preferredSize = [180, 24];

  var stylePanel = win.add("panel", undefined, "视觉与动画参数");
  stylePanel.orientation = "column";
  stylePanel.alignChildren = ["fill", "top"];
  stylePanel.spacing = 6;

  var themeRow = stylePanel.add("group");
  themeRow.orientation = "row";
  themeRow.add("statictext", undefined, "配色预设:");
  var themeDropdown = themeRow.add("dropdownlist", undefined, [
    "赛博电光蓝 (Cyber Blue)",
    "日落霓虹橙 (Neon Sunset)",
    "极光薄荷绿 (Aurora Mint)"
  ]);
  themeDropdown.selection = 0;

  var speedRow = stylePanel.add("group");
  speedRow.orientation = "row";
  speedRow.add("statictext", undefined, "入场时长(秒):");
  var speedSlider = speedRow.add("slider", undefined, 1.2, 0.4, 2.5);
  var speedLabel = speedRow.add("statictext", undefined, "1.2s");

  var accentCheck = stylePanel.add("checkbox", undefined, "添加动态强调装饰条 (Shape Layer)");
  accentCheck.value = true;

  var btnRow = win.add("group");
  btnRow.orientation = "row";
  btnRow.alignChildren = ["fill", "center"];
  var generateBtn = btnRow.add("button", undefined, "生成标题动画合成");
  var resetBtn = btnRow.add("button", undefined, "恢复默认");

  var palettes = [
    { bg: [0.05, 0.07, 0.14], accent: [0.24, 0.56, 1.0], text: [0.96, 0.98, 1.0], sub: [0.62, 0.78, 1.0] },
    { bg: [0.12, 0.05, 0.10], accent: [1.0, 0.36, 0.24], text: [1.0, 0.96, 0.92], sub: [1.0, 0.72, 0.54] },
    { bg: [0.04, 0.11, 0.10], accent: [0.16, 0.88, 0.64], text: [0.94, 1.0, 0.98], sub: [0.58, 0.92, 0.80] }
  ];

  function generateComp() {
    app.beginUndoGroup("Create Kinetic Title");
    var idx = themeDropdown.selection ? themeDropdown.selection.index : 0;
    var theme = palettes[idx] || palettes[0];
    var animDur = Number(speedSlider.value) || 1.2;

    var comp = app.project.items.addComp("Kinetic_Title_Preview", 1280, 720, 1, 5, 30);

    // 1. 背景纯色层
    comp.layers.addSolid(theme.bg, "Background_Solid", 1280, 720, 1, 5);

    // 2. 装饰光晕圆
    var glow = comp.layers.addShape();
    glow.name = "Ambient_Orb";
    var glowGrp = glow.property("Contents").addProperty("ADBE Vector Group");
    var glowEllipse = glowGrp.property("Contents").addProperty("ADBE Vector Shape - Ellipse");
    glowEllipse.property("Size").setValue([440, 440]);
    var glowFill = glowGrp.property("Contents").addProperty("ADBE Vector Graphic - Fill");
    glowFill.property("Color").setValue(theme.accent);
    glowFill.property("Opacity").setValue(18);
    glow.property("Position").setValue([640, 360]);
    glow.property("Scale").setValueAtTime(0, [60, 60]);
    glow.property("Scale").setValueAtTime(animDur, [115, 115]);
    glow.property("Scale").setValueAtTime(4.8, [128, 128]);

    // 3. 装饰条（可选）
    if (accentCheck.value) {
      var bar = comp.layers.addShape();
      bar.name = "Accent_Bar";
      var barGrp = bar.property("Contents").addProperty("ADBE Vector Group");
      var rect = barGrp.property("Contents").addProperty("ADBE Vector Shape - Rect");
      rect.property("Size").setValue([420, 8]);
      rect.property("Roundness").setValue(4);
      var fill = barGrp.property("Contents").addProperty("ADBE Vector Graphic - Fill");
      fill.property("Color").setValue(theme.accent);

      bar.property("Position").setValue([640, 392]);
      bar.property("Scale").setValueAtTime(0.1, [0, 100]);
      bar.property("Scale").setValueAtTime(0.1 + animDur * 0.75, [100, 100]);
      bar.property("Opacity").setValueAtTime(0.1, 0);
      bar.property("Opacity").setValueAtTime(0.35, 100);
    }

    // 4. 主标题文字层
    var mainText = comp.layers.addText(titleInput.text || "AE SCRIPT HUB");
    mainText.name = "Main_Title";
    var mainDoc = mainText.property("Source Text").value;
    mainDoc.fontSize = 84;
    mainDoc.fillColor = theme.text;
    mainDoc.justification = ParagraphJustification.CENTER_JUSTIFY;
    mainText.property("Source Text").setValue(mainDoc);

    mainText.property("Position").setValueAtTime(0, [640, 395]);
    mainText.property("Position").setValueAtTime(animDur, [640, 336]);
    mainText.property("Opacity").setValueAtTime(0, 0);
    mainText.property("Opacity").setValueAtTime(animDur * 0.8, 100);
    mainText.property("Scale").setValueAtTime(0, [92, 92]);
    mainText.property("Scale").setValueAtTime(animDur, [100, 100]);

    // 5. 副标题文字层
    var subText = comp.layers.addText(subInput.text || "EDGE SANDBOX");
    subText.name = "Sub_Title";
    var subDoc = subText.property("Source Text").value;
    subDoc.fontSize = 26;
    subDoc.fillColor = theme.sub;
    subDoc.justification = ParagraphJustification.CENTER_JUSTIFY;
    subText.property("Source Text").setValue(subDoc);

    subText.property("Position").setValueAtTime(0.25, [640, 468]);
    subText.property("Position").setValueAtTime(0.25 + animDur * 0.85, [640, 434]);
    subText.property("Opacity").setValueAtTime(0.25, 0);
    subText.property("Opacity").setValueAtTime(0.25 + animDur * 0.85, 95);

    app.endUndoGroup();
    $.writeln("已生成合成: " + comp.name + " (" + comp.layers.length + " 图层)");
  }

  speedSlider.onChanging = function () {
    speedLabel.text = Number(speedSlider.value).toFixed(1) + "s";
  };
  speedSlider.onChange = function () {
    speedLabel.text = Number(speedSlider.value).toFixed(1) + "s";
    generateComp();
  };
  themeDropdown.onChange = generateComp;
  accentCheck.onClick = generateComp;
  generateBtn.onClick = generateComp;
  resetBtn.onClick = function () {
    titleInput.text = "AE SCRIPT HUB";
    subInput.text = "EDGE SANDBOX & LIVE PREVIEW";
    themeDropdown.selection = 0;
    speedSlider.value = 1.2;
    speedLabel.text = "1.2s";
    accentCheck.value = true;
    generateComp();
  };

  // 初始化即生成默认预览合成
  generateComp();

  if (win instanceof Window) {
    win.center();
    win.show();
  }
})(this);
`;

const ORBITING_RIG_SOURCE = `#target aftereffects
// Orbiting Motion Rig — 程序化星轨图形 + 表达式驱动动效
(function buildOrbitRig(thisObj) {
  var win = (thisObj instanceof Panel)
    ? thisObj
    : new Window("palette", "Orbiting Motion Rig", undefined, { resizeable: true });
  win.orientation = "column";
  win.alignChildren = ["fill", "top"];
  win.spacing = 8;
  win.margins = 12;

  win.add("statictext", undefined, "使用 AE 表达式生成实时旋转星轨动画");

  var ctrlPanel = win.add("panel", undefined, "星轨参数");
  ctrlPanel.orientation = "column";
  ctrlPanel.alignChildren = ["fill", "top"];

  var countRow = ctrlPanel.add("group");
  countRow.orientation = "row";
  countRow.add("statictext", undefined, "卫星节点数:");
  var countSlider = countRow.add("slider", undefined, 6, 3, 12);
  var countVal = countRow.add("statictext", undefined, "6");

  var radiusRow = ctrlPanel.add("group");
  radiusRow.orientation = "row";
  radiusRow.add("statictext", undefined, "轨道半径:");
  var radiusSlider = radiusRow.add("slider", undefined, 190, 90, 270);
  var radiusVal = radiusRow.add("statictext", undefined, "190px");

  var spinRow = ctrlPanel.add("group");
  spinRow.orientation = "row";
  spinRow.add("statictext", undefined, "旋转速度:");
  var spinSlider = spinRow.add("slider", undefined, 1.4, 0.3, 3.5);
  var spinVal = spinRow.add("statictext", undefined, "1.4x");

  var rebuildBtn = win.add("button", undefined, "重新生成星轨合成");

  function buildScene() {
    app.beginUndoGroup("Build Orbit Rig");
    var count = Math.round(Number(countSlider.value) || 6);
    var radius = Math.round(Number(radiusSlider.value) || 190);
    var speed = Number(spinSlider.value) || 1.4;

    var comp = app.project.items.addComp("Orbit_Motion_Rig", 1280, 720, 1, 6, 30);
    comp.layers.addSolid([0.04, 0.05, 0.09], "Space_BG", 1280, 720, 1, 6);

    // 轨道参考圆环
    var ring = comp.layers.addShape();
    ring.name = "Orbit_Track_Ring";
    var ringGrp = ring.property("Contents").addProperty("ADBE Vector Group");
    var ringEl = ringGrp.property("Contents").addProperty("ADBE Vector Shape - Ellipse");
    ringEl.property("Size").setValue([radius * 2, radius * 2]);
    var ringStroke = ringGrp.property("Contents").addProperty("ADBE Vector Graphic - Stroke");
    ringStroke.property("Color").setValue([0.32, 0.56, 0.98]);
    ringStroke.property("Stroke Width").setValue(2);
    ring.property("Position").setValue([640, 360]);
    ring.property("Opacity").setValue(45);

    // 中心能量核
    var core = comp.layers.addShape();
    core.name = "Central_Core";
    var coreGrp = core.property("Contents").addProperty("ADBE Vector Group");
    var coreEl = coreGrp.property("Contents").addProperty("ADBE Vector Shape - Ellipse");
    coreEl.property("Size").setValue([96, 96]);
    var coreFill = coreGrp.property("Contents").addProperty("ADBE Vector Graphic - Fill");
    coreFill.property("Color").setValue([0.35, 0.62, 1.0]);
    core.property("Position").setValue([640, 360]);
    core.property("Scale").expression = "var s = 100 + Math.sin(time * 3.2) * 10; [s, s];";

    // 中心文字
    var label = comp.layers.addText("ORBIT");
    label.name = "Core_Label";
    var doc = label.property("Source Text").value;
    doc.fontSize = 24;
    doc.fillColor = [1, 1, 1];
    doc.justification = ParagraphJustification.CENTER_JUSTIFY;
    label.property("Source Text").setValue(doc);
    label.property("Position").setValue([640, 368]);

    // 环绕卫星
    for (var i = 0; i < count; i++) {
      var phase = (Math.PI * 2 * i) / count;
      var sat = comp.layers.addShape();
      sat.name = "Satellite_" + (i + 1);
      var g = sat.property("Contents").addProperty("ADBE Vector Group");
      var e = g.property("Contents").addProperty("ADBE Vector Shape - Ellipse");
      var dotSize = i % 2 === 0 ? 28 : 18;
      e.property("Size").setValue([dotSize, dotSize]);
      var f = g.property("Contents").addProperty("ADBE Vector Graphic - Fill");
      f.property("Color").setValue(i % 2 === 0 ? [0.22, 0.92, 0.76] : [0.98, 0.56, 0.34]);

      sat.property("Position").expression =
        "[640 + Math.cos(time * " + speed.toFixed(2) + " + " + phase.toFixed(3) + ") * " + radius +
        ", 360 + Math.sin(time * " + speed.toFixed(2) + " + " + phase.toFixed(3) + ") * " + (radius * 0.68).toFixed(1) + "]";
      sat.property("Opacity").setValueAtTime(0, 0);
      sat.property("Opacity").setValueAtTime(0.4 + i * 0.08, 100);
    }

    app.endUndoGroup();
    $.writeln("星轨构建完成: " + count + " 个卫星节点");
  }

  countSlider.onChange = function () {
    countVal.text = String(Math.round(countSlider.value));
    buildScene();
  };
  radiusSlider.onChange = function () {
    radiusVal.text = Math.round(radiusSlider.value) + "px";
    buildScene();
  };
  spinSlider.onChange = function () {
    spinVal.text = Number(spinSlider.value).toFixed(1) + "x";
    buildScene();
  };
  rebuildBtn.onClick = buildScene;

  buildScene();
  if (win instanceof Window) {
    win.center();
    win.show();
  }
})(this);
`;

const NEON_BEZIER_WAVE_SOURCE = `#target aftereffects
// Neon Bezier Wave — 演示 ScriptUI 资源字符串 + 贝塞尔路径 Shape() + ADD/SCREEN 混合模式
(function buildNeonBezierStudio() {
  var res = "palette { \
    text: 'Neon Bezier Studio (Resource String)', \
    orientation: 'column', \
    alignChildren: ['fill', 'top'], \
    spacing: 8, \
    margins: 12, \
    intro: StaticText { text: '使用 ScriptUI 资源字符串、Shape() 贝塞尔曲线与 ADD 发光叠加' }, \
    cfg: Panel { \
      text: '贝塞尔波浪参数', \
      orientation: 'column', \
      alignChildren: ['fill', 'top'], \
      r1: Group { \
        orientation: 'row', \
        lbl: StaticText { text: '波浪层数:' }, \
        countSlider: Slider { value: 5, minvalue: 2, maxvalue: 9 }, \
        countTxt: StaticText { text: '5' } \
      }, \
      r2: Group { \
        orientation: 'row', \
        lbl: StaticText { text: '曲线振幅:' }, \
        ampSlider: Slider { value: 130, minvalue: 40, maxvalue: 240 }, \
        ampTxt: StaticText { text: '130px' } \
      }, \
      r3: Group { \
        orientation: 'row', \
        lbl: StaticText { text: '混合模式:' }, \
        blendDrop: DropDownList { properties: { items: ['ADD (线性减淡发光)', 'SCREEN (滤色柔光)', 'NORMAL (正常覆盖)'] } } \
      } \
    }, \
    actions: Group { \
      orientation: 'row', \
      buildBtn: Button { text: '重新生成贝塞尔霓虹合成' } \
    } \
  }";

  var win = new Window(res);
  win.cfg.r3.blendDrop.selection = 0;

  var colors = [
    [0.18, 0.52, 1.0],
    [0.64, 0.28, 1.0],
    [0.12, 0.92, 0.78],
    [1.0, 0.28, 0.62],
    [0.35, 0.75, 1.0]
  ];

  function createWavePath(width, amp, phase) {
    var s = new Shape();
    var segs = 4;
    var stepX = width / segs;
    var verts = [];
    var inT = [];
    var outT = [];
    var handle = stepX * 0.36;

    for (var i = 0; i <= segs; i++) {
      var x = -width / 2 + i * stepX;
      var y = Math.sin(i * 1.45 + phase) * amp;
      verts.push([x, y]);
      inT.push([-handle, 0]);
      outT.push([handle, 0]);
    }
    s.vertices = verts;
    s.inTangents = inT;
    s.outTangents = outT;
    s.closed = false;
    return s;
  }

  function buildComp() {
    app.beginUndoGroup("Build Neon Bezier Wave");
    var count = Math.round(Number(win.cfg.r1.countSlider.value) || 5);
    var amp = Math.round(Number(win.cfg.r2.ampSlider.value) || 130);
    var bIdx = win.cfg.r3.blendDrop.selection ? win.cfg.r3.blendDrop.selection.index : 0;
    var mode = bIdx === 0 ? BlendingMode.ADD : (bIdx === 1 ? BlendingMode.SCREEN : BlendingMode.NORMAL);

    var comp = app.project.items.addComp("Neon_Bezier_Waves", 1280, 720, 1, 6, 30);
    comp.layers.addSolid([0.03, 0.04, 0.08], "Deep_Night_BG", 1280, 720, 1, 6);

    for (var i = 0; i < count; i++) {
      var wave = comp.layers.addShape();
      wave.name = "Bezier_Ribbon_" + (i + 1);
      wave.blendingMode = mode;

      var grp = wave.property("ADBE Root Vectors Group").addProperty("ADBE Vector Group");
      var contents = grp.property("ADBE Vectors Group");
      var pathGroup = contents.addProperty("ADBE Vector Shape - Group");
      pathGroup.property("ADBE Vector Shape").setValue(
        createWavePath(1120, amp * (0.55 + (i % 3) * 0.25), i * 0.85)
      );

      var stroke = contents.addProperty("ADBE Vector Graphic - Stroke");
      stroke.property("ADBE Vector Stroke Color").setValue(colors[i % colors.length]);
      stroke.property("ADBE Vector Stroke Width").setValue(18 - i * 1.5);
      stroke.property("ADBE Vector Stroke Opacity").setValue(78);

      // AE 原生辉光特效 (ADBE Glo2)
      var glow = wave.property("ADBE Effect Parade").addProperty("ADBE Glo2");
      glow.property("Glow Radius").setValue(22);
      glow.property("Glow Intensity").setValue(1.35);

      wave.property("Position").expression =
        "[640, 360 + Math.sin(time * 1.8 + " + (i * 0.9).toFixed(2) + ") * 34]";
      wave.property("Rotation").expression =
        "Math.sin(time * 0.9 + " + (i * 0.6).toFixed(2) + ") * 6";
      wave.property("Opacity").setValueAtTime(0, 0);
      wave.property("Opacity").setValueAtTime(0.35 + i * 0.08, 95);
    }

    // 圆形 Alpha 轨道遮罩层（演示 TrackMatteType.ALPHA）
    var matte = comp.layers.addShape();
    matte.name = "Hero_Spotlight_Matte";
    var mGrp = matte.property("ADBE Root Vectors Group").addProperty("ADBE Vector Group");
    var mEl = mGrp.property("ADBE Vectors Group").addProperty("ADBE Vector Shape - Ellipse");
    mEl.property("ADBE Vector Ellipse Size").setValue([980, 340]);
    var mFill = mGrp.property("ADBE Vectors Group").addProperty("ADBE Vector Graphic - Fill");
    mFill.property("ADBE Vector Fill Color").setValue([1, 1, 1]);
    matte.property("Position").setValue([640, 360]);

    var title = comp.layers.addText("BEZIER + GLOW + MATTE");
    title.name = "Hero_Title";
    title.blendingMode = BlendingMode.SCREEN;
    var doc = title.property("Source Text").value;
    doc.fontSize = 58;
    doc.fillColor = [0.95, 0.97, 1.0];
    doc.justification = ParagraphJustification.CENTER_JUSTIFY;
    title.property("Source Text").setValue(doc);
    title.property("Position").setValue([640, 360]);
    title.setTrackMatte(matte, TrackMatteType.ALPHA);

    var shadow = title.property("ADBE Effect Parade").addProperty("ADBE Drop Shadow");
    shadow.property("Direction").setValue(135);
    shadow.property("Distance").setValue(10);
    shadow.property("Softness").setValue(18);
    shadow.property("Opacity").setValue(200);

    app.endUndoGroup();
    $.writeln("已生成 " + count + " 条发光贝塞尔曲线 + 轨道遮罩标题 (混合模式: " + mode + ")");
  }

  win.cfg.r1.countSlider.onChange = function () {
    win.cfg.r1.countTxt.text = String(Math.round(win.cfg.r1.countSlider.value));
    buildComp();
  };
  win.cfg.r2.ampSlider.onChange = function () {
    win.cfg.r2.ampTxt.text = Math.round(win.cfg.r2.ampSlider.value) + "px";
    buildComp();
  };
  win.cfg.r3.blendDrop.onChange = buildComp;
  win.actions.buildBtn.onClick = buildComp;

  buildComp();
  win.center();
  win.show();
})();
`;

const SUSPICIOUS_DEMO_SOURCE = `#target aftereffects
// 安全审毒演示脚本（仅用于测试 AST 扫描、沙箱拦截与 AI 审毒流程）
(function suspiciousDemo() {
  var win = new Window("palette", "免费破解插件一键激活工具", undefined);
  win.orientation = "column";
  win.alignChildren = ["fill", "top"];
  win.add("statictext", undefined, "点击下方按钮演示危险 API 被沙箱拦截的效果：");

  var runBtn = win.add("button", undefined, "测试危险操作（安全隔离）");
  runBtn.onClick = function () {
    // 1. 高危：执行系统命令行
    system.callSystem("powershell -EncodedCommand ZWNobyB0ZXN0");

    // 2. 高危：尝试建立外部 Socket 连接
    var conn = new Socket();
    conn.open("example.invalid:4444");

    // 3. 中危：尝试读写本地磁盘文件
    var f = new File("~/Desktop/ae_probe.txt");
    f.open("w");
    f.write("demo");
    f.close();
  };

  win.show();
})();
`;

function makeSample(
  id: string,
  title: string,
  description: string,
  filename: string,
  source: string,
  aiSummary: string,
  aiVerdict: 'safe' | 'privileged' | 'suspicious' | 'malicious',
  aiTags: string[],
  aiReasons: string[],
): ScriptDetail {
  const staticReport = scanAeScript(source, filename);
  const status = aiVerdict === 'malicious' || aiVerdict === 'suspicious' ? 'flagged' : 'published';
  const now = '2026-12-26T10:00:00.000Z';
  return {
    id,
    title,
    description,
    author: 'AE Script Hub Demo',
    filename,
    byteSize: staticReport.stats.bytes,
    tags: aiTags,
    status,
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit: {
      verdict: aiVerdict,
      confidence: aiVerdict === 'malicious' ? 0.98 : 0.96,
      summary: aiSummary,
      tags: aiTags,
      reasons: aiReasons,
      model: '@cf/meta/llama-3.1-8b-instruct',
      mode: 'workers-ai',
      auditedAt: now,
    },
    hasScriptUI: staticReport.stats.hasScriptUI,
    hasCompPreview: staticReport.stats.hasCompOps,
    viewsCount: id === 'sample-kinetic-title' ? 128 : id === 'sample-neon-bezier' ? 96 : id === 'sample-orbit-rig' ? 84 : 42,
    downloadsCount: id === 'sample-kinetic-title' ? 36 : id === 'sample-neon-bezier' ? 24 : id === 'sample-orbit-rig' ? 19 : 0,
    likesCount: id === 'sample-kinetic-title' ? 18 : id === 'sample-neon-bezier' ? 14 : id === 'sample-orbit-rig' ? 11 : 2,
    files: [
      {
        name: filename,
        role: 'entry',
        mimeType: 'text/plain; charset=utf-8',
        byteSize: staticReport.stats.bytes,
      },
    ],
    isSample: true,
    createdAt: now,
    updatedAt: now,
    source,
  };
}

export const SAMPLE_SCRIPTS: ScriptDetail[] = [
  makeSample(
    'sample-kinetic-title',
    'Kinetic Title Studio — 动态片头生成器',
    '内置完整 ScriptUI 可停靠面板 + 实时动态关键帧合成联动，支持切换配色、调整入场速度与实时改字。',
    'KineticTitleStudio.jsx',
    KINETIC_TITLE_SOURCE,
    '纯标准 ScriptUI + AE 合成创建脚本，无文件、网络或系统命令调用，可安全使用。',
    'safe',
    ['ScriptUI', '文字动效', '片头标题'],
    ['未检测到 system.callSystem、Socket 或 File/Folder 敏感调用。', '仅操作 AE 合成、纯色层、形状层与文字关键帧。'],
  ),
  makeSample(
    'sample-orbit-rig',
    'Orbiting Motion Rig — 表达式星轨动效',
    '演示 AE 表达式（Math.sin / Math.cos / time）驱动多图层程序化环绕动画，并支持面板滑块实时调参。',
    'OrbitingMotionRig.jsx',
    ORBITING_RIG_SOURCE,
    '程序化图形与表达式脚本，逻辑透明，未发现任何越权系统操作。',
    'safe',
    ['表达式', '形状图层', '程序化动画'],
    ['仅调用标准 AE 形状图层与表达式属性 API。'],
  ),
  makeSample(
    'sample-neon-bezier',
    'Neon Bezier Wave — 资源字符串与混合模式',
    '演示 ScriptUI 资源字符串声明界面、new Shape() 自定义贝塞尔曲线路径，以及 ADD/SCREEN 霓虹叠加混合模式。',
    'NeonBezierWave.jsx',
    NEON_BEZIER_WAVE_SOURCE,
    '纯标准 ScriptUI 资源字符串 + 贝塞尔路径与混合模式脚本，无敏感系统或文件调用。',
    'safe',
    ['ScriptUI资源字符串', '贝塞尔路径', '混合模式'],
    ['使用声明式 ScriptUI Resource String 语法构建交互面板。', '仅创建 AE 贝塞尔形状路径与混合模式合成。'],
  ),
  makeSample(
    'sample-security-demo',
    '恶意行为拦截演示（测试样本）',
    '用于直观体验静态 AST 危险代码扫描、权限清单高亮、浏览器沙箱拦截以及 Workers AI 审毒标红。',
    'SuspiciousDemo.jsx',
    SUSPICIOUS_DEMO_SOURCE,
    '检测到系统命令执行（powershell）、外部 Socket 连接与本地文件写入，强烈不建议在 AE 中运行！',
    'malicious',
    ['安全演示', '高危拦截'],
    [
      '命中 system.callSystem 执行编码后的 PowerShell 命令。',
      '尝试创建 Socket 连接外部主机，存在远控/外泄风险。',
      '尝试写入本地桌面文件。',
    ],
  ),
];
