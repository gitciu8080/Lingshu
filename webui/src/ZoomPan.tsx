/* 共用 SVG 缩放/平移交互（资产拓扑与威胁导图一致）：
   - 滚轮以光标为锚点缩放（40%~400%）
   - 指针拖拽平移；位移超过阈值才判为拖拽，避免误触节点点击
   - 左上悬浮工具条：放大 / 缩小 / 重置 / 当前倍率

   坐标换算要点：SVG 用 viewBox + preserveAspectRatio="xMidYMid meet"，
   存在 letterbox 留白，client 坐标必须按「实际缩放比 + 居中偏移」反算，
   否则滚轮锚点在非等比容器里会漂移。
*/
import { useEffect, useRef, useState } from "react";
import { Minus, Plus, RotateCcw } from "lucide-react";

export type ViewTransform = { k: number; x: number; y: number };

export const ZOOM_MIN = 0.4;
export const ZOOM_MAX = 4;
const ZOOM_STEP = 1.2;
const DRAG_THRESHOLD_PX = 5;

export type ZoomPanHandlers = {
  onPointerDown: (event: React.PointerEvent<SVGSVGElement>) => void;
  onPointerMove: (event: React.PointerEvent<SVGSVGElement>) => void;
  onPointerUp: () => void;
  onPointerCancel: () => void;
};

export function useSvgZoomPan({ width, height }: { width: number; height: number }) {
  const [view, setView] = useState<ViewTransform>({ k: 1, x: 0, y: 0 });
  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<{
    pointerId: number;
    downX: number;
    downY: number;
    originX: number;
    originY: number;
    startVbX: number;
    startVbY: number;
    moved: boolean;
  } | null>(null);

  // viewBox 尺寸随数据变化，用 ref 供事件回调读取最新值
  const sizeRef = useRef({ width, height });
  sizeRef.current = { width, height };

  const svgPoint = (event: { clientX: number; clientY: number }) => {
    const svg = svgRef.current;
    if (!svg) return null;
    const rect = svg.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    const { width: vbW, height: vbH } = sizeRef.current;
    const scale = Math.min(rect.width / vbW, rect.height / vbH);
    const offsetX = (rect.width - vbW * scale) / 2;
    const offsetY = (rect.height - vbH * scale) / 2;
    return {
      x: (event.clientX - rect.left - offsetX) / scale,
      y: (event.clientY - rect.top - offsetY) / scale,
    };
  };

  // React 的 onWheel 挂在根节点且为 passive，preventDefault 无效——原生监听
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const point = svgPoint(event);
      if (!point) return;
      setView((current) => {
        const factor = event.deltaY < 0 ? ZOOM_STEP : 1 / ZOOM_STEP;
        const k = Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, current.k * factor));
        const ratio = k / current.k;
        return {
          k,
          x: point.x - (point.x - current.x) * ratio,
          y: point.y - (point.y - current.y) * ratio,
        };
      });
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, []);

  const zoomAt = (factor: number) => {
    setView((current) => {
      const k = Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, current.k * factor));
      const ratio = k / current.k;
      const centerX = sizeRef.current.width / 2;
      const centerY = sizeRef.current.height / 2;
      return {
        k,
        x: centerX - (centerX - current.x) * ratio,
        y: centerY - (centerY - current.y) * ratio,
      };
    });
  };

  const reset = () => setView({ k: 1, x: 0, y: 0 });

  const onPointerDown = (event: React.PointerEvent<SVGSVGElement>) => {
    const point = svgPoint(event);
    dragRef.current = {
      pointerId: event.pointerId,
      downX: event.clientX,
      downY: event.clientY,
      originX: view.x,
      originY: view.y,
      startVbX: point?.x ?? 0,
      startVbY: point?.y ?? 0,
      moved: false,
    };
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      /* 指针可能已释放；拖拽状态仍可用 */
    }
  };

  const onPointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = event.clientX - drag.downX;
    const dy = event.clientY - drag.downY;
    if (Math.abs(dx) + Math.abs(dy) > DRAG_THRESHOLD_PX) drag.moved = true;
    if (!drag.moved) return;
    const point = svgPoint(event);
    if (!point) return;
    // 平移量 = 指针在 viewBox 内的位移（与缩放系数无关）
    setView((current) => ({
      ...current,
      x: drag.originX + (point.x - drag.startVbX),
      y: drag.originY + (point.y - drag.startVbY),
    }));
  };

  const endDrag = () => {
    // click 在 pointerup 之后触发，延迟清理让节点点击能读到 moved 状态
    window.setTimeout(() => { dragRef.current = null; }, 0);
  };

  const handlers: ZoomPanHandlers = {
    onPointerDown,
    onPointerMove,
    onPointerUp: endDrag,
    onPointerCancel: endDrag,
  };

  return {
    svgRef,
    view,
    handlers,
    zoomAt,
    reset,
    /** 节点 onClick 里先判：本次指针操作是否已被当作拖拽 */
    dragMoved: () => Boolean(dragRef.current?.moved),
    transform: `translate(${view.x},${view.y}) scale(${view.k})`,
  };
}

/** 左上悬浮缩放工具条（与资产拓扑同款样式） */
export function ZoomControls({ k, zoomAt, reset }: {
  k: number;
  zoomAt: (factor: number) => void;
  reset: () => void;
}) {
  return (
    <div className="topo-controls">
      <button type="button" title="放大" onClick={() => zoomAt(ZOOM_STEP)}>
        <Plus size={13} />
      </button>
      <button type="button" title="缩小" onClick={() => zoomAt(1 / ZOOM_STEP)}>
        <Minus size={13} />
      </button>
      <button type="button" title="重置视图" onClick={reset}>
        <RotateCcw size={13} />
      </button>
      <span className="topo-zoom">{Math.round(k * 100)}%</span>
    </div>
  );
}
