import SwiftUI

public enum TBTheme {
    public static let canvas = Color(nsColor: .windowBackgroundColor)
    public static let panel = Color(nsColor: .controlBackgroundColor)
    public static let glassBorder = Color(nsColor: .separatorColor)
    public static let hairline = Color(nsColor: .separatorColor)
    public static let accent = Color.accentColor
    public static let good = Color(nsColor: .systemGreen)
    public static let warning = Color(nsColor: .systemOrange)
    public static let critical = Color(nsColor: .systemRed)
    public static let textPrimary = Color.primary
    public static let textSecondary = Color.secondary
    public static let textMuted = Color(nsColor: .secondaryLabelColor)
}

extension VaultProtectionMode {
    var modeTint: Color {
        switch self {
        case .armedHold: return TBTheme.good
        case .strictStop: return TBTheme.critical
        case .watchOnly: return Color(nsColor: .systemBlue)
        case .disabled: return TBTheme.textMuted
        }
    }
}

struct ProtectionStatusBadge: View {
    let title: String
    let tint: Color
    var wraps = false

    var body: some View {
        Text(title.uppercased())
            .font(.system(size: 10, weight: .bold, design: .monospaced))
            .foregroundStyle(tint)
            .lineLimit(wraps ? 2 : 1)
            .fixedSize(horizontal: !wraps, vertical: wraps)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 7))
            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(tint.opacity(0.38), lineWidth: 1))
            .layoutPriority(1)
    }
}

public struct PulsingStatusDot: View {
    public var color: Color
    public var size: CGFloat = 8

    public init(color: Color, size: CGFloat = 8) {
        self.color = color
        self.size = size
    }

    public var body: some View {
        // Static two-ring LED indicator: crisp aesthetic with zero continuous CoreAnimation/GPU redraw overhead
        ZStack {
            Circle()
                .fill(color.opacity(0.24))
                .frame(width: size * 2.0, height: size * 2.0)

            Circle()
                .fill(color)
                .frame(width: size, height: size)
        }
        .frame(width: size * 2.3, height: size * 2.3)
    }
}

public struct VerdictChip: View {
    public let verdict: AccessVerdict
    private let intervention: InterventionOutcome?
    private let isMuted: Bool
    private let wraps: Bool
    @ObservedObject private var l10n = LocalizationManager.shared

    public init(verdict: AccessVerdict, intervention: InterventionOutcome? = nil, isMuted: Bool = false, wraps: Bool = false) {
        self.verdict = verdict
        self.intervention = intervention
        self.isMuted = isMuted
        self.wraps = wraps
    }

    private var indicator: (symbol: String, color: Color) {
        if isMuted {
            return ("bell.slash.fill", .secondary)
        }
        switch intervention {
        case .failed: return ("exclamationmark.triangle.fill", TBTheme.critical)
        case .killSent, .openDenied, .terminationBlocked: return ("xmark.circle.fill", TBTheme.critical)
        case .exited, .recycled, .previousSession: return ("minus.circle", .secondary)
        case .protectedSystemProcess, .activeInputEventTap, .alertOnly: return ("exclamationmark.triangle.fill", TBTheme.warning)
        default: break
        }
        switch verdict {
        case .allowed: return ("checkmark.circle", TBTheme.good)
        case .held: return ("pause.circle.fill", TBTheme.warning)
        case .stopped: return ("xmark.circle", TBTheme.critical)
        case .watched: return ("eye", .secondary)
        case .alertOnly: return ("exclamationmark.triangle.fill", TBTheme.warning)
        }
    }

    public var body: some View {
        let labelText = isMuted
            ? L10n.tr("Muted", "Wyciszono", lang: l10n.activeLanguage)
            : (intervention?.label(l10n.activeLanguage) ?? verdict.localizedBadgeText(lang: l10n.activeLanguage).capitalized)
        return HStack(spacing: 5) {
            Image(systemName: indicator.symbol)
                .foregroundStyle(indicator.color)
                .accessibilityHidden(true)
            Text(labelText)
                .foregroundStyle(.primary)
                .lineLimit(wraps ? 2 : 1)
        }
        .font(.caption.weight(.medium))
        .fixedSize(horizontal: !wraps, vertical: wraps)
    }
}

public struct GlassCardModifier: ViewModifier {
    var cornerRadius: CGFloat = 14
    var borderTint: Color = TBTheme.glassBorder

    public func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(TBTheme.panel)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderTint, lineWidth: 1)
            )
    }
}

public extension View {
    func tbGlassCard(cornerRadius: CGFloat = 14, borderTint: Color = TBTheme.glassBorder) -> some View {
        modifier(GlassCardModifier(cornerRadius: cornerRadius, borderTint: borderTint))
    }
}
