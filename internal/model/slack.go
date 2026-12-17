package model

type GetSlackHistoryRequest struct {
	Channel   string `url:"channel"`
	Inclusive bool   `url:"inclusive"`
	Limit     int    `url:"limit"`
	Oldest    string `url:"oldest"`
	Latest    string `url:"latest"`
	Cursor    string `url:"cursor"`
}

type GetSlackHistoryResponse struct {
	Ok                  bool             `json:"ok"`
	Oldest              string           `json:"oldest"`
	Messages            []Message        `json:"messages"`
	HasMore             bool             `json:"has_more"`
	PinCount            int              `json:"pin_count"`
	ChannelActionsTs    string           `json:"channel_actions_ts"`
	ChannelActionsCount int              `json:"channel_actions_count"`
	ResponseMetadata    ResponseMetadata `json:"response_metadata"`
}

type ResponseMetadata struct {
	NextCursor string `json:"next_cursor"`
}

type Message struct {
	Subtype string        `json:"subtype"`
	Text    string        `json:"text"`
	Type    string        `json:"type"`
	Ts      string        `json:"ts"`
	BotId   string        `json:"bot_id"`
	Blocks  []interface{} `json:"blocks"`
}
