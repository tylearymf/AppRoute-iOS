import SwiftUI
import UIKit

enum GlassTheme {
    static let accent = Color.accentColor
    static let cyan = Color.accentColor
    static let violet = Color.accentColor
    static let mint = Color(uiColor: .systemGreen)
    static let coral = Color(uiColor: .systemRed)

    static let cardRadius: CGFloat = 18
    static let heroRadius: CGFloat = 20

    static var pageBackground: Color {
        Color(uiColor: .systemGroupedBackground)
    }

    static var cardBackground: Color {
        Color(uiColor: .secondarySystemGroupedBackground)
    }
}

// MARK: - Glass Surface

struct LiquidGlassModifier<S: Shape>: ViewModifier {
    let shape: S
    var tint: Color? = nil
    var interactive: Bool = false
    var borderStrength: Double = 0.08

    @ViewBuilder
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            nativeGlass(content)
        } else {
            fallbackGlass(content)
        }
        #else
        fallbackGlass(content)
        #endif
    }

    #if compiler(>=6.2)
    @available(iOS 26.0, *)
    private func nativeGlass(_ content: Content) -> some View {
        let glass: Glass = {
            var value: Glass = .regular
            if let tint { value = value.tint(tint) }
            if interactive { value = value.interactive() }
            return value
        }()
        return content.glassEffect(glass, in: shape)
    }
    #endif

    private func fallbackGlass(_ content: Content) -> some View {
        content
            .background {
                ZStack {
                    shape.fill(.regularMaterial)
                    if let tint {
                        shape.fill(tint.opacity(0.05))
                    }
                }
            }
            .overlay {
                shape.stroke(Color.primary.opacity(borderStrength), lineWidth: 0.5)
            }
            .shadow(color: Color.black.opacity(0.04), radius: 8, x: 0, y: 3)
    }
}

extension View {
    func liquidGlass<S: Shape>(in shape: S, tint: Color? = nil, interactive: Bool = false, borderStrength: Double = 0.08) -> some View {
        modifier(LiquidGlassModifier(shape: shape, tint: tint, interactive: interactive, borderStrength: borderStrength))
    }
}

// MARK: - Buttons & Controls

private struct GlassFallbackButtonStyle: ButtonStyle {
    let prominent: Bool
    let tint: Color
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.medium))
            .foregroundStyle(prominent ? Color.white : tint)
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background {
                if prominent {
                    Capsule().fill(tint)
                } else {
                    Capsule().fill(Color(uiColor: .secondarySystemFill))
                }
            }
            .opacity(isEnabled ? (configuration.isPressed ? 0.72 : 1) : 0.45)
            .scaleEffect(configuration.isPressed ? 0.985 : 1)
            .animation(.easeOut(duration: 0.15), value: configuration.isPressed)
    }
}

extension View {
    @ViewBuilder
    func glassButton(prominent: Bool = false, tint: Color = GlassTheme.accent) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            if prominent {
                self.buttonStyle(.glassProminent).tint(tint)
            } else {
                self.buttonStyle(.glass).tint(tint)
            }
        } else {
            self.buttonStyle(GlassFallbackButtonStyle(prominent: prominent, tint: tint))
        }
        #else
        self.buttonStyle(GlassFallbackButtonStyle(prominent: prominent, tint: tint))
        #endif
    }
}

struct GlassSegmentedControl<Value: Hashable>: View {
    struct Option {
        let value: Value
        let title: String
        var icon: String? = nil
    }

    let options: [Option]
    @Binding var selection: Value
    var tint: Color = GlassTheme.accent

    var body: some View {
        HStack(spacing: 2) {
            ForEach(Array(options.enumerated()), id: \.offset) { _, option in
                let isSelected = selection == option.value
                Button {
                    selection = option.value
                } label: {
                    HStack(spacing: 4) {
                        if let icon = option.icon {
                            Image(systemName: icon)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(isSelected ? tint : Color.secondary)
                        }
                        Text(option.title)
                            .font(.caption.weight(isSelected ? .semibold : .medium))
                            .lineLimit(1)
                    }
                    .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
                    .background {
                        if isSelected {
                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                .fill(Color(uiColor: .systemBackground))
                                .shadow(color: Color.black.opacity(0.06), radius: 3, y: 1)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(2)
        .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
    }
}

struct GlassTextFieldModifier: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.horizontal, 12)
            .padding(.vertical, 11)
            .background(Color(uiColor: .secondarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

extension View {
    func glassField() -> some View {
        modifier(GlassTextFieldModifier())
    }
}

// MARK: - Cards & Labels

struct GlassCard<Content: View>: View {
    var cornerRadius: CGFloat = GlassTheme.cardRadius
    var padding: CGFloat = 16
    var tint: Color? = nil
    var content: Content

    init(cornerRadius: CGFloat = GlassTheme.cardRadius, padding: CGFloat = 16, tint: Color? = nil, @ViewBuilder content: () -> Content) {
        self.cornerRadius = cornerRadius
        self.padding = padding
        self.tint = tint
        self.content = content()
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        VStack(alignment: .leading, spacing: 12) {
            content
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background {
            ZStack {
                shape.fill(GlassTheme.cardBackground)
                if let tint {
                    shape.fill(tint.opacity(0.05))
                }
            }
        }
        .overlay {
            if let tint {
                shape.stroke(tint.opacity(0.24), lineWidth: 0.75)
            }
        }
    }
}

struct GlassIconBadge: View {
    let icon: String
    var color: Color = GlassTheme.accent
    var size: CGFloat = 40

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
            .fill(color.opacity(0.10))
            .frame(width: size, height: size)
            .overlay {
                Image(systemName: icon)
                    .font(.system(size: size * 0.43, weight: .medium))
                    .foregroundStyle(color)
            }
    }
}

struct GlassPill: View {
    let text: String
    var color: Color = GlassTheme.accent
    var icon: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 7, weight: .semibold))
            }
            Text(text)
                .font(.caption2.weight(.medium))
        }
        .foregroundStyle(color)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.10), in: Capsule())
    }
}

struct GlassSectionHeader<Trailing: View>: View {
    let title: String
    var subtitle: String? = nil
    var icon: String? = nil
    var iconColor: Color = GlassTheme.accent
    var trailing: Trailing

    init(
        _ title: String,
        subtitle: String? = nil,
        icon: String? = nil,
        iconColor: Color = GlassTheme.accent,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.title = title
        self.subtitle = subtitle
        self.icon = icon
        self.iconColor = iconColor
        self.trailing = trailing()
    }

    var body: some View {
        HStack(spacing: 10) {
            if let icon {
                Image(systemName: icon)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(iconColor)
                    .frame(width: 22)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.headline.weight(.semibold))
                if let subtitle {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            trailing
        }
    }
}

extension GlassSectionHeader where Trailing == EmptyView {
    init(
        _ title: String,
        subtitle: String? = nil,
        icon: String? = nil,
        iconColor: Color = GlassTheme.accent
    ) {
        self.init(title, subtitle: subtitle, icon: icon, iconColor: iconColor) {
            EmptyView()
        }
    }
}

struct GlassEmptyState: View {
    let icon: String
    let title: String
    let message: String
    var color: Color = .secondary

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: icon)
                .font(.title2)
                .foregroundStyle(color.opacity(0.85))
            Text(title)
                .font(.subheadline.weight(.medium))
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 12)
    }
}

struct GlassSheetHeader: View {
    let icon: String
    let title: String
    let message: String
    var tint: Color = GlassTheme.accent

    var body: some View {
        GlassCard {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .font(.title3)
                    .foregroundStyle(tint)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title)
                        .font(.headline)
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

struct GlassCloseButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "xmark")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
        }
        .accessibilityLabel("关闭")
    }
}
