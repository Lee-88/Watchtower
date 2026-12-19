namespace Watchtower;

public record PostureCheck(string Id, string Title, string State, string Summary, string Evidence, string Action, string? Settings = null);
