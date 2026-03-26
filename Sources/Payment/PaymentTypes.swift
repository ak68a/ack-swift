import Foundation

/// A payment request with one or more payment options
public struct PaymentRequest: Codable, Sendable {
    public var id: String
    public var description: String?
    public var serviceCallback: String?
    public var expiresAt: String?
    public var paymentOptions: [PaymentOption]

    public init(
        id: String,
        description: String? = nil,
        serviceCallback: String? = nil,
        expiresAt: String? = nil,
        paymentOptions: [PaymentOption]
    ) {
        self.id = id
        self.description = description
        self.serviceCallback = serviceCallback
        self.expiresAt = expiresAt
        self.paymentOptions = paymentOptions
    }
}

/// A single payment option within a request
public struct PaymentOption: Codable, Sendable {
    public var id: String
    public var amount: String
    public var decimals: Int
    public var currency: String
    public var recipient: String
    public var network: String?
    public var paymentService: String?
    public var receiptService: String?

    public init(
        id: String,
        amount: String,
        decimals: Int,
        currency: String,
        recipient: String,
        network: String? = nil,
        paymentService: String? = nil,
        receiptService: String? = nil
    ) {
        self.id = id
        self.amount = amount
        self.decimals = decimals
        self.currency = currency
        self.recipient = recipient
        self.network = network
        self.paymentService = paymentService
        self.receiptService = receiptService
    }
}

/// Check if an object is a valid payment request
public func isPaymentRequest(_ request: PaymentRequest) -> Bool {
    !request.id.isEmpty && !request.paymentOptions.isEmpty
}
